const std = @import("std");
const vaxis = @import("vaxis");
const config = @import("config");

/// 24-bit truecolor RGB token from docs/ui-specs/layout-and-tokens.md §4.
pub const Rgb = struct {
    r: u8,
    g: u8,
    b: u8,

    /// Build an RGB token from a 0xRRGGBB literal.
    pub fn fromHex(hex: u24) Rgb {
        return .{
            .r = @intCast((hex >> 16) & 0xff),
            .g = @intCast((hex >> 8) & 0xff),
            .b = @intCast(hex & 0xff),
        };
    }

    /// Convert to a libvaxis truecolor value.
    pub fn toVaxis(self: Rgb) vaxis.Color {
        return .{ .rgb = .{ self.r, self.g, self.b } };
    }

    /// Exact channel equality.
    pub fn eql(self: Rgb, other: Rgb) bool {
        return self.r == other.r and self.g == other.g and self.b == other.b;
    }

    /// Raw RGB byte triple used across module boundaries.
    pub fn triple(self: Rgb) [3]u8 {
        return .{ self.r, self.g, self.b };
    }
};

/// Detected or reported terminal/system appearance.
pub const ColorScheme = enum { dark, light };

/// Built-in color theme identifiers (`TUI-THM-001.I1`).
pub const ThemeId = enum {
    auto,
    dark,
    light,
    catppuccin_mocha,
    catppuccin_latte,
    tokyo_night,
    gruvbox_dark,
    gruvbox_light,
    nord,
    high_contrast_dark,
    high_contrast_light,

    /// All built-in identifiers in picker order.
    pub const all = [_]ThemeId{
        .auto,
        .dark,
        .light,
        .catppuccin_mocha,
        .catppuccin_latte,
        .tokyo_night,
        .gruvbox_dark,
        .gruvbox_light,
        .nord,
        .high_contrast_dark,
        .high_contrast_light,
    };

    /// Parse a config/CLI theme identifier, returning null when unknown.
    pub fn parse(text: []const u8) ?ThemeId {
        inline for (all) |id| {
            if (std.mem.eql(u8, text, id.name())) return id;
        }
        return null;
    }

    /// Alias for `parse`.
    pub fn fromString(text: []const u8) ?ThemeId {
        return parse(text);
    }

    /// Wire/config identifier string.
    pub fn name(self: ThemeId) []const u8 {
        return switch (self) {
            .auto => "auto",
            .dark => "dark",
            .light => "light",
            .catppuccin_mocha => "catppuccin-mocha",
            .catppuccin_latte => "catppuccin-latte",
            .tokyo_night => "tokyo-night",
            .gruvbox_dark => "gruvbox-dark",
            .gruvbox_light => "gruvbox-light",
            .nord => "nord",
            .high_contrast_dark => "high-contrast-dark",
            .high_contrast_light => "high-contrast-light",
        };
    }

    /// Index into `ThemeId.all`.
    pub fn index(self: ThemeId) usize {
        return @backingInt(self);
    }

    /// Resolve an identifier from its picker index, clamped to valid bounds.
    pub fn fromIndex(index_in: usize) ThemeId {
        const max_index = all.len - 1;
        return all[@min(index_in, max_index)];
    }
};

/// All built-in identifiers in picker order (alias of `ThemeId.all`).
pub const theme_ids = ThemeId.all;

/// Parse a built-in theme identifier string.
pub fn parseThemeId(text: []const u8) ?ThemeId {
    return ThemeId.parse(text);
}

/// Complete color palette for one concrete theme (`TUI-THM-001.I3`, `I4`).
/// @implements(TUI-THM-001#d68d8ce6)
pub const Theme = struct {
    surface_base: Rgb,
    surface_panel: Rgb,
    surface_elevated: Rgb,
    surface_bar: Rgb,
    surface_selection: Rgb,
    border_vm: Rgb,
    border_menu: Rgb,
    border_dialog: Rgb,
    border_danger: Rgb,
    border_subtle: Rgb,
    text_primary: Rgb,
    text_secondary: Rgb,
    success: Rgb,
    success_bg: Rgb,
    danger: Rgb,
    danger_bg: Rgb,
    warning: Rgb,
    warning_bg: Rgb,
    accent: Rgb,
    agent_badge_fg: Rgb,
    agent_badge_bg: Rgb,
    vm_badge_fg: Rgb,
    vm_badge_bg: Rgb,
    split_badge_fg: Rgb,
    split_badge_bg: Rgb,
    menu_badge_fg: Rgb,
    menu_badge_bg: Rgb,
    dialog_badge_fg: Rgb,
    dialog_badge_bg: Rgb,
};

/// Built-in `dark` palette (layout-and-tokens.md §4 reference table).
pub const dark_theme: Theme = .{
    .surface_base = Rgb.fromHex(0x0f1320),
    .surface_panel = Rgb.fromHex(0x182033),
    .surface_elevated = Rgb.fromHex(0x222c44),
    .surface_bar = Rgb.fromHex(0x111827),
    .surface_selection = Rgb.fromHex(0x2b3b5e),
    .border_vm = Rgb.fromHex(0xc084fc),
    .border_menu = Rgb.fromHex(0xfacc15),
    .border_dialog = Rgb.fromHex(0x38bdf8),
    .border_danger = Rgb.fromHex(0xf87171),
    .border_subtle = Rgb.fromHex(0x475569),
    .text_primary = Rgb.fromHex(0xf1f5f9),
    .text_secondary = Rgb.fromHex(0x94a3b8),
    .success = Rgb.fromHex(0x4ade80),
    .success_bg = Rgb.fromHex(0x14532d),
    .danger = Rgb.fromHex(0xf87171),
    .danger_bg = Rgb.fromHex(0x4c1d24),
    .warning = Rgb.fromHex(0xfbbf24),
    .warning_bg = Rgb.fromHex(0x453214),
    .accent = Rgb.fromHex(0x38bdf8),
    .agent_badge_fg = Rgb.fromHex(0x08121f),
    .agent_badge_bg = Rgb.fromHex(0x38bdf8),
    .vm_badge_fg = Rgb.fromHex(0x19082b),
    .vm_badge_bg = Rgb.fromHex(0xc084fc),
    .split_badge_fg = Rgb.fromHex(0x052e16),
    .split_badge_bg = Rgb.fromHex(0x4ade80),
    .menu_badge_fg = Rgb.fromHex(0x1f1603),
    .menu_badge_bg = Rgb.fromHex(0xfacc15),
    .dialog_badge_fg = Rgb.fromHex(0x062127),
    .dialog_badge_bg = Rgb.fromHex(0x22d3ee),
};

/// Built-in `light` palette (layout-and-tokens.md §4 reference table).
pub const light_theme: Theme = .{
    .surface_base = Rgb.fromHex(0xeef2f6),
    .surface_panel = Rgb.fromHex(0xffffff),
    .surface_elevated = Rgb.fromHex(0xe2e8f0),
    .surface_bar = Rgb.fromHex(0xcbd5e1),
    .surface_selection = Rgb.fromHex(0xdbeafe),
    .border_vm = Rgb.fromHex(0x7c3aed),
    .border_menu = Rgb.fromHex(0xb45309),
    .border_dialog = Rgb.fromHex(0x0284c7),
    .border_danger = Rgb.fromHex(0xb91c1c),
    .border_subtle = Rgb.fromHex(0x94a3b8),
    .text_primary = Rgb.fromHex(0x0f172a),
    .text_secondary = Rgb.fromHex(0x475569),
    .success = Rgb.fromHex(0x15803d),
    .success_bg = Rgb.fromHex(0xdcfce7),
    .danger = Rgb.fromHex(0xb91c1c),
    .danger_bg = Rgb.fromHex(0xfee2e2),
    .warning = Rgb.fromHex(0xb45309),
    .warning_bg = Rgb.fromHex(0xfef3c7),
    .accent = Rgb.fromHex(0x0284c7),
    .agent_badge_fg = Rgb.fromHex(0xffffff),
    .agent_badge_bg = Rgb.fromHex(0x0284c7),
    .vm_badge_fg = Rgb.fromHex(0xffffff),
    .vm_badge_bg = Rgb.fromHex(0x7c3aed),
    .split_badge_fg = Rgb.fromHex(0xffffff),
    .split_badge_bg = Rgb.fromHex(0x15803d),
    .menu_badge_fg = Rgb.fromHex(0xffffff),
    .menu_badge_bg = Rgb.fromHex(0xb45309),
    .dialog_badge_fg = Rgb.fromHex(0xffffff),
    .dialog_badge_bg = Rgb.fromHex(0x0e7490),
};

/// Catppuccin Mocha palette.
pub const catppuccin_mocha_theme: Theme = .{
    .surface_base = Rgb.fromHex(0x1e1e2e),
    .surface_panel = Rgb.fromHex(0x2a2b3c),
    .surface_elevated = Rgb.fromHex(0x35374d),
    .surface_bar = Rgb.fromHex(0x181825),
    .surface_selection = Rgb.fromHex(0x45475a),
    .border_vm = Rgb.fromHex(0xcba6f7),
    .border_menu = Rgb.fromHex(0xf9e2af),
    .border_dialog = Rgb.fromHex(0x89dceb),
    .border_danger = Rgb.fromHex(0xf38ba8),
    .border_subtle = Rgb.fromHex(0x6c7086),
    .text_primary = Rgb.fromHex(0xcdd6f4),
    .text_secondary = Rgb.fromHex(0xa6adc8),
    .success = Rgb.fromHex(0xa6e3a1),
    .success_bg = Rgb.fromHex(0x263f31),
    .danger = Rgb.fromHex(0xf38ba8),
    .danger_bg = Rgb.fromHex(0x4a2433),
    .warning = Rgb.fromHex(0xf9e2af),
    .warning_bg = Rgb.fromHex(0x473c24),
    .accent = Rgb.fromHex(0x89b4fa),
    .agent_badge_fg = Rgb.fromHex(0x11111b),
    .agent_badge_bg = Rgb.fromHex(0x89b4fa),
    .vm_badge_fg = Rgb.fromHex(0x11111b),
    .vm_badge_bg = Rgb.fromHex(0xcba6f7),
    .split_badge_fg = Rgb.fromHex(0x11111b),
    .split_badge_bg = Rgb.fromHex(0xa6e3a1),
    .menu_badge_fg = Rgb.fromHex(0x11111b),
    .menu_badge_bg = Rgb.fromHex(0xf9e2af),
    .dialog_badge_fg = Rgb.fromHex(0x11111b),
    .dialog_badge_bg = Rgb.fromHex(0x89dceb),
};

/// Catppuccin Latte palette.
pub const catppuccin_latte_theme: Theme = .{
    .surface_base = Rgb.fromHex(0xeff1f5),
    .surface_panel = Rgb.fromHex(0xffffff),
    .surface_elevated = Rgb.fromHex(0xe6e9ef),
    .surface_bar = Rgb.fromHex(0xdce0e8),
    .surface_selection = Rgb.fromHex(0xccd0da),
    .border_vm = Rgb.fromHex(0x8839ef),
    .border_menu = Rgb.fromHex(0xdf8e1d),
    .border_dialog = Rgb.fromHex(0x1e66f5),
    .border_danger = Rgb.fromHex(0xd20f39),
    .border_subtle = Rgb.fromHex(0x9ca0b0),
    .text_primary = Rgb.fromHex(0x4c4f69),
    .text_secondary = Rgb.fromHex(0x5c5f77),
    .success = Rgb.fromHex(0x2e7d32),
    .success_bg = Rgb.fromHex(0xdcf3d7),
    .danger = Rgb.fromHex(0xd20f39),
    .danger_bg = Rgb.fromHex(0xfadce2),
    .warning = Rgb.fromHex(0x9a5b0b),
    .warning_bg = Rgb.fromHex(0xfaead1),
    .accent = Rgb.fromHex(0x1e66f5),
    .agent_badge_fg = Rgb.fromHex(0xffffff),
    .agent_badge_bg = Rgb.fromHex(0x1e66f5),
    .vm_badge_fg = Rgb.fromHex(0xffffff),
    .vm_badge_bg = Rgb.fromHex(0x8839ef),
    .split_badge_fg = Rgb.fromHex(0xffffff),
    .split_badge_bg = Rgb.fromHex(0x2e7d32),
    .menu_badge_fg = Rgb.fromHex(0x11111b),
    .menu_badge_bg = Rgb.fromHex(0xdf8e1d),
    .dialog_badge_fg = Rgb.fromHex(0x11111b),
    .dialog_badge_bg = Rgb.fromHex(0x179299),
};

/// Tokyo Night palette.
pub const tokyo_night_theme: Theme = .{
    .surface_base = Rgb.fromHex(0x1a1b26),
    .surface_panel = Rgb.fromHex(0x24283b),
    .surface_elevated = Rgb.fromHex(0x2f3549),
    .surface_bar = Rgb.fromHex(0x16161e),
    .surface_selection = Rgb.fromHex(0x3b4261),
    .border_vm = Rgb.fromHex(0xbb9af7),
    .border_menu = Rgb.fromHex(0xe0af68),
    .border_dialog = Rgb.fromHex(0x7dcfff),
    .border_danger = Rgb.fromHex(0xf7768e),
    .border_subtle = Rgb.fromHex(0x565f89),
    .text_primary = Rgb.fromHex(0xc0caf5),
    .text_secondary = Rgb.fromHex(0xa9b1d6),
    .success = Rgb.fromHex(0x9ece6a),
    .success_bg = Rgb.fromHex(0x1f3d2b),
    .danger = Rgb.fromHex(0xf7768e),
    .danger_bg = Rgb.fromHex(0x4a2633),
    .warning = Rgb.fromHex(0xe0af68),
    .warning_bg = Rgb.fromHex(0x45351f),
    .accent = Rgb.fromHex(0x7aa2f7),
    .agent_badge_fg = Rgb.fromHex(0x16161e),
    .agent_badge_bg = Rgb.fromHex(0x7aa2f7),
    .vm_badge_fg = Rgb.fromHex(0x16161e),
    .vm_badge_bg = Rgb.fromHex(0xbb9af7),
    .split_badge_fg = Rgb.fromHex(0x16161e),
    .split_badge_bg = Rgb.fromHex(0x9ece6a),
    .menu_badge_fg = Rgb.fromHex(0x16161e),
    .menu_badge_bg = Rgb.fromHex(0xe0af68),
    .dialog_badge_fg = Rgb.fromHex(0x16161e),
    .dialog_badge_bg = Rgb.fromHex(0x7dcfff),
};

/// Gruvbox Dark palette.
pub const gruvbox_dark_theme: Theme = .{
    .surface_base = Rgb.fromHex(0x282828),
    .surface_panel = Rgb.fromHex(0x32302f),
    .surface_elevated = Rgb.fromHex(0x3c3836),
    .surface_bar = Rgb.fromHex(0x1d2021),
    .surface_selection = Rgb.fromHex(0x504945),
    .border_vm = Rgb.fromHex(0xd3869b),
    .border_menu = Rgb.fromHex(0xfabd2f),
    .border_dialog = Rgb.fromHex(0x83a598),
    .border_danger = Rgb.fromHex(0xfb4934),
    .border_subtle = Rgb.fromHex(0x665c54),
    .text_primary = Rgb.fromHex(0xebdbb2),
    .text_secondary = Rgb.fromHex(0xa89984),
    .success = Rgb.fromHex(0xb8bb26),
    .success_bg = Rgb.fromHex(0x3a3f1f),
    .danger = Rgb.fromHex(0xfb4934),
    .danger_bg = Rgb.fromHex(0x4a2420),
    .warning = Rgb.fromHex(0xfabd2f),
    .warning_bg = Rgb.fromHex(0x453a1f),
    .accent = Rgb.fromHex(0x83a598),
    .agent_badge_fg = Rgb.fromHex(0x1d2021),
    .agent_badge_bg = Rgb.fromHex(0x83a598),
    .vm_badge_fg = Rgb.fromHex(0x1d2021),
    .vm_badge_bg = Rgb.fromHex(0xd3869b),
    .split_badge_fg = Rgb.fromHex(0x1d2021),
    .split_badge_bg = Rgb.fromHex(0xb8bb26),
    .menu_badge_fg = Rgb.fromHex(0x1d2021),
    .menu_badge_bg = Rgb.fromHex(0xfabd2f),
    .dialog_badge_fg = Rgb.fromHex(0x1d2021),
    .dialog_badge_bg = Rgb.fromHex(0x8ec07c),
};

/// Gruvbox Light palette.
pub const gruvbox_light_theme: Theme = .{
    .surface_base = Rgb.fromHex(0xfbf1c7),
    .surface_panel = Rgb.fromHex(0xfdf6e3),
    .surface_elevated = Rgb.fromHex(0xebdbb2),
    .surface_bar = Rgb.fromHex(0xd5c4a1),
    .surface_selection = Rgb.fromHex(0xd8c8a0),
    .border_vm = Rgb.fromHex(0xb16286),
    .border_menu = Rgb.fromHex(0x9c6210),
    .border_dialog = Rgb.fromHex(0x076678),
    .border_danger = Rgb.fromHex(0xcc241d),
    .border_subtle = Rgb.fromHex(0x928374),
    .text_primary = Rgb.fromHex(0x3c3836),
    .text_secondary = Rgb.fromHex(0x504945),
    .success = Rgb.fromHex(0x79740e),
    .success_bg = Rgb.fromHex(0xd9e0a3),
    .danger = Rgb.fromHex(0xcc241d),
    .danger_bg = Rgb.fromHex(0xf4c7c3),
    .warning = Rgb.fromHex(0x9c6210),
    .warning_bg = Rgb.fromHex(0xf6e3b4),
    .accent = Rgb.fromHex(0x076678),
    .agent_badge_fg = Rgb.fromHex(0xffffff),
    .agent_badge_bg = Rgb.fromHex(0x076678),
    .vm_badge_fg = Rgb.fromHex(0xffffff),
    .vm_badge_bg = Rgb.fromHex(0x9d4e73),
    .split_badge_fg = Rgb.fromHex(0xffffff),
    .split_badge_bg = Rgb.fromHex(0x79740e),
    .menu_badge_fg = Rgb.fromHex(0xffffff),
    .menu_badge_bg = Rgb.fromHex(0x9c6210),
    .dialog_badge_fg = Rgb.fromHex(0xffffff),
    .dialog_badge_bg = Rgb.fromHex(0x427b58),
};

/// Nord palette.
pub const nord_theme: Theme = .{
    .surface_base = Rgb.fromHex(0x2e3440),
    .surface_panel = Rgb.fromHex(0x3b4252),
    .surface_elevated = Rgb.fromHex(0x434c5e),
    .surface_bar = Rgb.fromHex(0x242933),
    .surface_selection = Rgb.fromHex(0x4c566a),
    .border_vm = Rgb.fromHex(0xb48ead),
    .border_menu = Rgb.fromHex(0xebcb8b),
    .border_dialog = Rgb.fromHex(0x88c0d0),
    .border_danger = Rgb.fromHex(0xbf616a),
    .border_subtle = Rgb.fromHex(0x616e88),
    .text_primary = Rgb.fromHex(0xeceff4),
    .text_secondary = Rgb.fromHex(0xd8dee9),
    .success = Rgb.fromHex(0xa3be8c),
    .success_bg = Rgb.fromHex(0x2e4638),
    .danger = Rgb.fromHex(0xbf616a),
    .danger_bg = Rgb.fromHex(0x4a2b32),
    .warning = Rgb.fromHex(0xebcb8b),
    .warning_bg = Rgb.fromHex(0x453c2b),
    .accent = Rgb.fromHex(0x88c0d0),
    .agent_badge_fg = Rgb.fromHex(0x2e3440),
    .agent_badge_bg = Rgb.fromHex(0x88c0d0),
    .vm_badge_fg = Rgb.fromHex(0x1f2430),
    .vm_badge_bg = Rgb.fromHex(0xb48ead),
    .split_badge_fg = Rgb.fromHex(0x2e3440),
    .split_badge_bg = Rgb.fromHex(0xa3be8c),
    .menu_badge_fg = Rgb.fromHex(0x2e3440),
    .menu_badge_bg = Rgb.fromHex(0xebcb8b),
    .dialog_badge_fg = Rgb.fromHex(0x2e3440),
    .dialog_badge_bg = Rgb.fromHex(0x8fbcbb),
};

/// High-contrast dark palette.
pub const high_contrast_dark_theme: Theme = .{
    .surface_base = Rgb.fromHex(0x000000),
    .surface_panel = Rgb.fromHex(0x0d0d0d),
    .surface_elevated = Rgb.fromHex(0x1c1c1c),
    .surface_bar = Rgb.fromHex(0x050505),
    .surface_selection = Rgb.fromHex(0x333333),
    .border_vm = Rgb.fromHex(0xf0abfc),
    .border_menu = Rgb.fromHex(0xfde047),
    .border_dialog = Rgb.fromHex(0x22d3ee),
    .border_danger = Rgb.fromHex(0xff5555),
    .border_subtle = Rgb.fromHex(0xa1a1aa),
    .text_primary = Rgb.fromHex(0xffffff),
    .text_secondary = Rgb.fromHex(0xe4e4e7),
    .success = Rgb.fromHex(0x4ade80),
    .success_bg = Rgb.fromHex(0x052e16),
    .danger = Rgb.fromHex(0xff5555),
    .danger_bg = Rgb.fromHex(0x450a0a),
    .warning = Rgb.fromHex(0xfde047),
    .warning_bg = Rgb.fromHex(0x422006),
    .accent = Rgb.fromHex(0x22d3ee),
    .agent_badge_fg = Rgb.fromHex(0x000000),
    .agent_badge_bg = Rgb.fromHex(0x22d3ee),
    .vm_badge_fg = Rgb.fromHex(0x000000),
    .vm_badge_bg = Rgb.fromHex(0xf0abfc),
    .split_badge_fg = Rgb.fromHex(0x000000),
    .split_badge_bg = Rgb.fromHex(0x4ade80),
    .menu_badge_fg = Rgb.fromHex(0x000000),
    .menu_badge_bg = Rgb.fromHex(0xfde047),
    .dialog_badge_fg = Rgb.fromHex(0x000000),
    .dialog_badge_bg = Rgb.fromHex(0x67e8f9),
};

/// High-contrast light palette.
pub const high_contrast_light_theme: Theme = .{
    .surface_base = Rgb.fromHex(0xf1f5f9),
    .surface_panel = Rgb.fromHex(0xffffff),
    .surface_elevated = Rgb.fromHex(0xe2e8f0),
    .surface_bar = Rgb.fromHex(0xcbd5e1),
    .surface_selection = Rgb.fromHex(0xbfdbfe),
    .border_vm = Rgb.fromHex(0x6d28d9),
    .border_menu = Rgb.fromHex(0x92400e),
    .border_dialog = Rgb.fromHex(0x0e7490),
    .border_danger = Rgb.fromHex(0xb91c1c),
    .border_subtle = Rgb.fromHex(0x334155),
    .text_primary = Rgb.fromHex(0x000000),
    .text_secondary = Rgb.fromHex(0x1e293b),
    .success = Rgb.fromHex(0x166534),
    .success_bg = Rgb.fromHex(0xdcfce7),
    .danger = Rgb.fromHex(0x991b1b),
    .danger_bg = Rgb.fromHex(0xfee2e2),
    .warning = Rgb.fromHex(0x92400e),
    .warning_bg = Rgb.fromHex(0xfef3c7),
    .accent = Rgb.fromHex(0x0e7490),
    .agent_badge_fg = Rgb.fromHex(0xffffff),
    .agent_badge_bg = Rgb.fromHex(0x0e7490),
    .vm_badge_fg = Rgb.fromHex(0xffffff),
    .vm_badge_bg = Rgb.fromHex(0x6d28d9),
    .split_badge_fg = Rgb.fromHex(0xffffff),
    .split_badge_bg = Rgb.fromHex(0x166534),
    .menu_badge_fg = Rgb.fromHex(0xffffff),
    .menu_badge_bg = Rgb.fromHex(0x92400e),
    .dialog_badge_fg = Rgb.fromHex(0xffffff),
    .dialog_badge_bg = Rgb.fromHex(0x0e7490),
};

/// Resolve a built-in theme id to a concrete palette (`auto` follows `detected_scheme`).
pub fn resolveTheme(id: ThemeId, detected_scheme: ColorScheme) Theme {
    return switch (id) {
        .auto => switch (detected_scheme) {
            .dark => dark_theme,
            .light => light_theme,
        },
        .dark => dark_theme,
        .light => light_theme,
        .catppuccin_mocha => catppuccin_mocha_theme,
        .catppuccin_latte => catppuccin_latte_theme,
        .tokyo_night => tokyo_night_theme,
        .gruvbox_dark => gruvbox_dark_theme,
        .gruvbox_light => gruvbox_light_theme,
        .nord => nord_theme,
        .high_contrast_dark => high_contrast_dark_theme,
        .high_contrast_light => high_contrast_light_theme,
    };
}

/// Detect light/dark appearance from an OSC 11 background RGB report.
pub fn detectFromOsc11Rgb(r: u8, g: u8, b: u8) ColorScheme {
    const luma: u32 = @as(u32, r) * 299 + @as(u32, g) * 587 + @as(u32, b) * 114;
    return if (luma >= 128 * 1000) .light else .dark;
}

/// Detect light/dark appearance from a `COLORFGBG` environment value
/// (`fg;bg`, ANSI color indices). Absent or malformed values fall back to dark.
pub fn detectFromColorFgBg(env_val: []const u8) ColorScheme {
    if (env_val.len == 0) return .dark;
    const trimmed = std.mem.trim(u8, env_val, " \t\r\n");
    if (trimmed.len == 0) return .dark;
    const last_sep = std.mem.lastIndexOfScalar(u8, trimmed, ';') orelse return .dark;
    const bg_text = trimmed[last_sep + 1 ..];
    if (bg_text.len == 0) return .dark;
    const bg = std.fmt.parseUnsigned(u8, bg_text, 10) catch return .dark;
    if (bg > 15) return .dark;
    return if (bg == 7 or bg >= 9) .light else .dark;
}

var active_theme: Theme = dark_theme;

/// Palette currently applied across all in-scope panels.
pub fn activeTheme() Theme {
    return active_theme;
}

/// Apply a concrete theme to all panels (in-scope active palette + terminal bridge).
pub fn setActiveTheme(theme: Theme) void {
    active_theme = theme;
    config.config.setActivePalette(.{
        .surface_base = theme.surface_base.triple(),
        .surface_panel = theme.surface_panel.triple(),
        .surface_elevated = theme.surface_elevated.triple(),
        .surface_bar = theme.surface_bar.triple(),
        .surface_selection = theme.surface_selection.triple(),
        .border_vm = theme.border_vm.triple(),
        .border_menu = theme.border_menu.triple(),
        .border_dialog = theme.border_dialog.triple(),
        .border_danger = theme.border_danger.triple(),
        .border_subtle = theme.border_subtle.triple(),
        .text_primary = theme.text_primary.triple(),
        .text_secondary = theme.text_secondary.triple(),
        .success = theme.success.triple(),
        .danger = theme.danger.triple(),
        .warning = theme.warning.triple(),
    });
}

/// Resolve and apply a theme id for a detected scheme.
pub fn setActiveThemeId(id: ThemeId, detected_scheme: ColorScheme) void {
    setActiveTheme(resolveTheme(id, detected_scheme));
}

/// WCAG relative luminance of an RGB token.
pub fn relativeLuminance(color: Rgb) f64 {
    const transform = struct {
        fn channel(v: u8) f64 {
            const s = @as(f64, @floatFromInt(v)) / 255.0;
            return if (s <= 0.04045) s / 12.92 else std.math.pow(f64, (s + 0.055) / 1.055, 2.4);
        }
    }.channel;
    return 0.2126 * transform(color.r) + 0.7152 * transform(color.g) + 0.0722 * transform(color.b);
}

/// WCAG contrast ratio between two RGB tokens (1.0..21.0).
pub fn contrastRatio(a: Rgb, b: Rgb) f64 {
    const la = relativeLuminance(a);
    const lb = relativeLuminance(b);
    const hi = @max(la, lb);
    const lo = @min(la, lb);
    return (hi + 0.05) / (lo + 0.05);
}

// ---------------------------------------------------------------------------
// Backward-compatible dark palette constants (out-of-scope callers may still
// reference these names; in-scope panels read activeTheme() at draw time).
// ---------------------------------------------------------------------------

/// AGENT badge foreground (`#08121f`).
pub const agent_badge_fg = dark_theme.agent_badge_fg;
/// AGENT badge background (`#38bdf8`).
pub const agent_badge_bg = dark_theme.agent_badge_bg;
/// VM badge foreground (`#19082b`).
pub const vm_badge_fg = dark_theme.vm_badge_fg;
/// VM badge background (`#c084fc`).
pub const vm_badge_bg = dark_theme.vm_badge_bg;
/// SPLIT badge foreground (`#052e16`).
pub const split_badge_fg = dark_theme.split_badge_fg;
/// SPLIT badge background (`#4ade80`).
pub const split_badge_bg = dark_theme.split_badge_bg;
/// MENU badge foreground (`#1f1603`).
pub const menu_badge_fg = dark_theme.menu_badge_fg;
/// MENU badge background (`#facc15`).
pub const menu_badge_bg = dark_theme.menu_badge_bg;
/// MENU accent / top border (`#facc15`).
pub const menu_border_color = dark_theme.border_menu;
/// MENU dock background (`#222c44`).
pub const menu_bg_color = dark_theme.surface_elevated;
/// DIALOG badge foreground (`#062127`).
pub const dialog_badge_fg = dark_theme.dialog_badge_fg;
/// DIALOG badge background (`#22d3ee`).
pub const dialog_badge_bg = dark_theme.dialog_badge_bg;
/// Standard modal dialog border (`#38bdf8`).
pub const dialog_border_color = dark_theme.border_dialog;
/// Standard modal dialog background (`#182033`).
pub const dialog_bg_color = dark_theme.surface_panel;
/// Approvals / warning accent (`#fbbf24`).
pub const warning_color = dark_theme.warning;
/// Approvals / warning badge background (`#453214`).
pub const warning_bg = dark_theme.warning_bg;
/// Blocked / destructive / offline accent (`#f87171`).
pub const danger_color = dark_theme.danger;
/// Blocked / destructive / offline badge background (`#4c1d24`).
pub const danger_bg = dark_theme.danger_bg;
/// Success / allowed / RW accent (`#4ade80`).
pub const success_color = dark_theme.success;
/// Success badge background (`#14532d`).
pub const success_bg = dark_theme.success_bg;
/// Primary text (`#f1f5f9`).
pub const text_primary = dark_theme.text_primary;
/// Secondary text (`#94a3b8`).
pub const text_secondary = dark_theme.text_secondary;
/// Status bar / terminal base background (`#111827`).
pub const bar_bg = dark_theme.surface_bar;

// ============================================================================
// Tests
// ============================================================================

const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;

fn expectSurfaceAndBorderSeparation(theme: Theme) !void {
    const surfaces = [_]Rgb{
        theme.surface_base,
        theme.surface_panel,
        theme.surface_elevated,
        theme.surface_bar,
        theme.surface_selection,
    };
    for (surfaces, 0..) |a, i| {
        for (surfaces[i + 1 ..]) |b| {
            try expect(!a.eql(b));
        }
    }
    const borders = [_]Rgb{
        theme.border_vm,
        theme.border_menu,
        theme.border_dialog,
        theme.border_danger,
        theme.border_subtle,
    };
    for (borders, 0..) |a, i| {
        for (borders[i + 1 ..]) |b| {
            try expect(!a.eql(b));
        }
    }
    // Primary text must stay readable on the primary surfaces.
    const text_surfaces = [_]Rgb{
        theme.surface_base,
        theme.surface_panel,
        theme.surface_elevated,
        theme.surface_bar,
    };
    for (text_surfaces) |surface| {
        try expect(contrastRatio(theme.text_primary, surface) >= 4.5);
        try expect(contrastRatio(theme.text_secondary, surface) >= 3.0);
        // Distinct panel borders stay clearly visible.
        try expect(contrastRatio(theme.border_dialog, surface) >= 2.0);
        try expect(contrastRatio(theme.border_vm, surface) >= 2.0);
    }
    // Semantic accents remain legible over their matching tinted backgrounds.
    try expect(contrastRatio(theme.success, theme.success_bg) >= 3.0);
    try expect(contrastRatio(theme.danger, theme.danger_bg) >= 3.0);
    try expect(contrastRatio(theme.warning, theme.warning_bg) >= 3.0);
    // Badge labels remain legible on dedicated badge backgrounds.
    try expect(contrastRatio(theme.agent_badge_fg, theme.agent_badge_bg) >= 3.0);
    try expect(contrastRatio(theme.vm_badge_fg, theme.vm_badge_bg) >= 3.0);
    try expect(contrastRatio(theme.split_badge_fg, theme.split_badge_bg) >= 3.0);
    try expect(contrastRatio(theme.menu_badge_fg, theme.menu_badge_bg) >= 3.0);
    try expect(contrastRatio(theme.dialog_badge_fg, theme.dialog_badge_bg) >= 3.0);
    // SPLIT badge background stays distinct from every other dedicated badge color.
    try expect(!theme.split_badge_bg.eql(theme.agent_badge_bg));
    try expect(!theme.split_badge_bg.eql(theme.vm_badge_bg));
    try expect(!theme.split_badge_bg.eql(theme.menu_badge_bg));
    try expect(!theme.split_badge_bg.eql(theme.dialog_badge_bg));
}

test "TUI-THM-001.I1 all 11 built-in theme identifiers parse and resolve" {
    // @test(TUI-THM-001.I1#05ef5f5c)
    const expected_names = [_][]const u8{
        "auto",               "dark",                "light",
        "catppuccin-mocha",   "catppuccin-latte",    "tokyo-night",
        "gruvbox-dark",       "gruvbox-light",       "nord",
        "high-contrast-dark", "high-contrast-light",
    };
    try expectEqual(expected_names.len, ThemeId.all.len);
    for (expected_names, 0..) |name, idx| {
        const id = ThemeId.parse(name) orelse return error.TestUnexpectedResult;
        try expectEqual(ThemeId.all[idx], id);
        try std.testing.expectEqualStrings(name, id.name());
        try expectEqual(id, ThemeId.fromIndex(idx));
    }
    try expect(ThemeId.parse("Dark") == null);
    try expect(ThemeId.parse("solarized") == null);
    try expect(ThemeId.parse("") == null);
    try expectEqual(ThemeId.high_contrast_light, ThemeId.fromIndex(999));
}

test "TUI-THM-001.I3 I4 dark and light reference palettes match layout-and-tokens.md and stay distinct" {
    // @test(TUI-THM-001.I3#ef739505)
    // @test(TUI-THM-001.I4#ab182cec)
    try expectEqual(Rgb.fromHex(0x0f1320), dark_theme.surface_base);
    try expectEqual(Rgb.fromHex(0x182033), dark_theme.surface_panel);
    try expectEqual(Rgb.fromHex(0x222c44), dark_theme.surface_elevated);
    try expectEqual(Rgb.fromHex(0x111827), dark_theme.surface_bar);
    try expectEqual(Rgb.fromHex(0x2b3b5e), dark_theme.surface_selection);
    try expectEqual(Rgb.fromHex(0xc084fc), dark_theme.border_vm);
    try expectEqual(Rgb.fromHex(0xfacc15), dark_theme.border_menu);
    try expectEqual(Rgb.fromHex(0x38bdf8), dark_theme.border_dialog);
    try expectEqual(Rgb.fromHex(0xf87171), dark_theme.border_danger);
    try expectEqual(Rgb.fromHex(0x475569), dark_theme.border_subtle);
    try expectEqual(Rgb.fromHex(0xf1f5f9), dark_theme.text_primary);
    try expectEqual(Rgb.fromHex(0x94a3b8), dark_theme.text_secondary);

    try expectEqual(Rgb.fromHex(0xeef2f6), light_theme.surface_base);
    try expectEqual(Rgb.fromHex(0xffffff), light_theme.surface_panel);
    try expectEqual(Rgb.fromHex(0xe2e8f0), light_theme.surface_elevated);
    try expectEqual(Rgb.fromHex(0xcbd5e1), light_theme.surface_bar);
    try expectEqual(Rgb.fromHex(0xdbeafe), light_theme.surface_selection);
    try expectEqual(Rgb.fromHex(0x7c3aed), light_theme.border_vm);
    try expectEqual(Rgb.fromHex(0xb45309), light_theme.border_menu);
    try expectEqual(Rgb.fromHex(0x0284c7), light_theme.border_dialog);
    try expectEqual(Rgb.fromHex(0x94a3b8), light_theme.border_subtle);
    try expectEqual(Rgb.fromHex(0x0f172a), light_theme.text_primary);
    try expectEqual(Rgb.fromHex(0x475569), light_theme.text_secondary);

    for (ThemeId.all) |id| {
        if (id == .auto) continue;
        const theme = resolveTheme(id, .dark);
        try expectSurfaceAndBorderSeparation(theme);
        // Every concrete theme is independent of detected scheme.
        try expect(std.meta.eql(theme, resolveTheme(id, .light)));
    }
    try expectEqual(light_theme, resolveTheme(.auto, .light));
    try expectEqual(dark_theme, resolveTheme(.auto, .dark));
}

test "TUI-THM-001.I2 scheme detection from OSC 11 luminance and COLORFGBG fallback" {
    // @test(TUI-THM-001.I2#bdf1a17a)
    // @test(TUI-THM-001.E1#9fe77cd1)
    try expectEqual(ColorScheme.dark, detectFromOsc11Rgb(0, 0, 0));
    try expectEqual(ColorScheme.light, detectFromOsc11Rgb(255, 255, 255));
    try expectEqual(ColorScheme.dark, detectFromOsc11Rgb(0x11, 0x18, 0x27));
    try expectEqual(ColorScheme.light, detectFromOsc11Rgb(0xee, 0xf2, 0xf6));

    try expectEqual(ColorScheme.dark, detectFromColorFgBg("15;0"));
    try expectEqual(ColorScheme.light, detectFromColorFgBg("0;15"));
    try expectEqual(ColorScheme.dark, detectFromColorFgBg("7;0"));
    try expectEqual(ColorScheme.dark, detectFromColorFgBg("15;8"));
    try expectEqual(ColorScheme.light, detectFromColorFgBg("0;7"));
    try expectEqual(ColorScheme.dark, detectFromColorFgBg(""));
    try expectEqual(ColorScheme.dark, detectFromColorFgBg("garbage"));
    try expectEqual(ColorScheme.dark, detectFromColorFgBg("15;not-a-number"));
    try expectEqual(ColorScheme.dark, detectFromColorFgBg("15;99"));
    try expectEqual(ColorScheme.dark, detectFromColorFgBg("15"));
}

test "TUI-THM-001 activeTheme/setActiveTheme updates active palette and terminal bridge" {
    // @test(TUI-THM-001.I2#bdf1a17a)
    const previous = activeTheme();
    defer setActiveTheme(previous);
    setActiveTheme(light_theme);
    try expectEqual(light_theme, activeTheme());
    const bridge = config.config.activePalette();
    try expectEqual(light_theme.surface_base.triple(), bridge.surface_base);
    try expectEqual(light_theme.border_vm.triple(), bridge.border_vm);
    try expectEqual(light_theme.text_primary.triple(), bridge.text_primary);
    setActiveThemeId(.auto, .dark);
    try expectEqual(dark_theme, activeTheme());
    try expectEqual(vaxis.Color{ .rgb = light_theme.agent_badge_bg.triple() }, light_theme.agent_badge_bg.toVaxis());
    try expect(Rgb.fromHex(0x38bdf8).eql(agent_badge_bg));
    try expect(!agent_badge_bg.eql(vm_badge_bg));
}

test "TUI-THM-001.I3 I4 property: contrast stays legible across every concrete theme" {
    // @test(TUI-THM-001.I3#ef739505)
    // @test(TUI-THM-001.I4#ab182cec)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(_: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const concrete = [_]ThemeId{
                .dark,                .light,       .catppuccin_mocha,
                .catppuccin_latte,    .tokyo_night, .gruvbox_dark,
                .gruvbox_light,       .nord,        .high_contrast_dark,
                .high_contrast_light,
            };
            const id = concrete[rng.uintLessThan(usize, concrete.len)];
            const scheme: ColorScheme = if (rng.boolean()) .light else .dark;
            try expectSurfaceAndBorderSeparation(resolveTheme(id, scheme));
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}
