const std = @import("std");
const security = @import("security");
const shortcut = @import("shortcut.zig");

pub const Env = struct {
    xdg_config_home: []const u8 = "",
    home: []const u8 = "",
};

pub const Error = error{
    OutOfMemory,
    ConfigUnreadable,
    MalformedJson,
    UnknownKey,
    WrongType,
    InvalidShortcut,
    DuplicateShortcut,
    InvalidVmShell,
    InvalidTemplatesDir,
    InvalidAgentName,
    DuplicateAgentName,
    InvalidThemeName,
    InvalidSplitPosition,
    InvalidSplitSizePercent,
    ConfigWriteFailed,
};

/// Edge of the viewport where the docked split console attaches (`CFG-HST-001.I6`).
pub const SplitPosition = enum {
    bottom,
    top,
    left,
    right,

    /// Parses the exact lowercase JSON spelling.
    pub fn parse(text: []const u8) ?SplitPosition {
        if (std.mem.eql(u8, text, "bottom")) return .bottom;
        if (std.mem.eql(u8, text, "top")) return .top;
        if (std.mem.eql(u8, text, "left")) return .left;
        if (std.mem.eql(u8, text, "right")) return .right;
        return null;
    }

    /// Returns the JSON/canonical spelling of this split position.
    pub fn label(self: SplitPosition) []const u8 {
        return @tagName(self);
    }
};

/// Built-in color theme identifiers accepted by the host config (`CFG-HST-001.I6`).
pub const builtin_theme_names = [_][]const u8{
    "auto",
    "dark",
    "light",
    "catppuccin-mocha",
    "catppuccin-latte",
    "tokyo-night",
    "gruvbox-dark",
    "gruvbox-light",
    "nord",
    "high-contrast-dark",
    "high-contrast-light",
};

/// Returns whether `name` is one of the 11 built-in color theme identifiers.
pub fn isValidThemeName(name: []const u8) bool {
    for (builtin_theme_names) |candidate| {
        if (std.mem.eql(u8, name, candidate)) return true;
    }
    return false;
}

/// Lightweight active-palette bridge shared with the terminal module (which
/// cannot import `tui` due to the compile-time module DAG). `tui.tokens`
/// updates this on every active-theme change; `terminal.viewport` reads it.
pub const ActivePalette = struct {
    surface_base: [3]u8 = .{ 0x0f, 0x13, 0x20 },
    surface_panel: [3]u8 = .{ 0x18, 0x20, 0x33 },
    surface_elevated: [3]u8 = .{ 0x22, 0x2c, 0x44 },
    surface_bar: [3]u8 = .{ 0x11, 0x18, 0x27 },
    surface_selection: [3]u8 = .{ 0x2b, 0x3b, 0x5e },
    border_vm: [3]u8 = .{ 0xc0, 0x84, 0xfc },
    border_menu: [3]u8 = .{ 0xfa, 0xcc, 0x15 },
    border_dialog: [3]u8 = .{ 0x38, 0xbd, 0xf8 },
    border_danger: [3]u8 = .{ 0xf8, 0x71, 0x71 },
    border_subtle: [3]u8 = .{ 0x47, 0x55, 0x69 },
    text_primary: [3]u8 = .{ 0xf1, 0xf5, 0xf9 },
    text_secondary: [3]u8 = .{ 0x94, 0xa3, 0xb8 },
    success: [3]u8 = .{ 0x4a, 0xde, 0x80 },
    danger: [3]u8 = .{ 0xf8, 0x71, 0x71 },
    warning: [3]u8 = .{ 0xfb, 0xbf, 0x24 },
};

var active_palette: ActivePalette = .{};

/// Current active palette for cross-module terminal rendering.
pub fn activePalette() ActivePalette {
    return active_palette;
}

/// Update the current active palette (called by `tui.tokens.setActiveTheme`).
pub fn setActivePalette(palette: ActivePalette) void {
    active_palette = palette;
}

var config_temp_counter: std.atomic.Value(u64) = .init(0);

pub const default_host_shortcut = shortcut.Chord{
    .modifier = .alt,
    .key = .{ .kind = .char, .value = 'M' },
};

pub const default_guest_shortcut = shortcut.Chord{
    .modifier = .alt,
    .key = .{ .kind = .char, .value = 'I' },
};

pub const default_split_shortcut = shortcut.Chord{
    .modifier = .alt,
    .key = .{ .kind = .char, .value = 'H' },
};

pub const default_focus_up_shortcut = shortcut.Chord{
    .modifier = .alt,
    .key = .{ .kind = .function, .arrow = .up },
};

pub const default_focus_down_shortcut = shortcut.Chord{
    .modifier = .alt,
    .key = .{ .kind = .function, .arrow = .down },
};

pub const default_focus_left_shortcut = shortcut.Chord{
    .modifier = .alt,
    .key = .{ .kind = .function, .arrow = .left },
};

pub const default_focus_right_shortcut = shortcut.Chord{
    .modifier = .alt,
    .key = .{ .kind = .function, .arrow = .right },
};

pub const default_split_position: SplitPosition = .bottom;
pub const default_split_size_percent: u8 = 35;
pub const min_split_size_percent: u8 = 20;
pub const max_split_size_percent: u8 = 70;

/// Partial update applied atomically to the host config file (`CFG-HST-001.I8`).
pub const SettingsUpdate = struct {
    host_shortcut: ?shortcut.Chord = null,
    guest_shortcut: ?shortcut.Chord = null,
    split_shortcut: ?shortcut.Chord = null,
    split_position: ?SplitPosition = null,
    split_size_percent: ?u8 = null,
    focus_up_shortcut: ?shortcut.Chord = null,
    focus_down_shortcut: ?shortcut.Chord = null,
    focus_left_shortcut: ?shortcut.Chord = null,
    focus_right_shortcut: ?shortcut.Chord = null,
    theme: ?[]const u8 = null,
};

const max_config_bytes: usize = 1024 * 1024;

const max_agent_name_len: usize = 63;

/// Built-in wrapper agent presets shown on first start and used by default
/// when no host config file exists (`CFG-HST-001.I2`).
pub const default_agents = [_][]const u8{
    "claude",
    "opencode",
    "codex",
    "gemini",
    "copilot",
    "cursor-agent",
    "vibe",
    "pi",
    "aider",
    "amp",
    "cline",
    "goose",
    "crush",
    "droid",
    "qwen",
};

const reserved_shell_keywords = [_][]const u8{
    "if",       "then",     "else",    "elif",      "fi",       "case",
    "esac",     "for",      "while",   "until",     "do",       "done",
    "in",       "function", "select",  "time",      "coproc",   "begin",
    "end",      "switch",   "and",     "or",        "not",      "break",
    "continue", "return",   "exit",    "exec",      "eval",     "command",
    "builtin",  "source",   "set",     "unset",     "export",   "local",
    "readonly", "alias",    "unalias", "cd",        "test",     "true",
    "false",    "repeat",   "foreach", "nocorrect", "argparse", "read",
    "status",   "string",
};

fn isReservedShellKeyword(name: []const u8) bool {
    for (reserved_shell_keywords) |keyword| {
        if (std.mem.eql(u8, name, keyword)) return true;
    }
    return false;
}

/// Returns whether `name` is a valid shell-safe wrapper agent identifier
/// (`^[a-zA-Z][a-zA-Z0-9_-]{0,62}$`, excluding `"perithek"` and reserved
/// POSIX/bash/zsh/fish shell keywords).
/// @implements(CFG-HST-001.I6#e36b829e)
pub fn isValidShellWrapperAgent(name: []const u8) bool {
    if (name.len == 0 or name.len > max_agent_name_len) return false;
    if (!std.ascii.isAlphabetic(name[0])) return false;
    for (name[1..]) |c| {
        if (!(std.ascii.isAlphanumeric(c) or c == '-' or c == '_')) return false;
    }
    if (std.ascii.eqlIgnoreCase(name, "perithek")) return false;
    if (isReservedShellKeyword(name)) return false;
    return true;
}

pub const HostConfig = struct {
    host_shortcut: shortcut.Chord,
    guest_shortcut: shortcut.Chord,
    split_shortcut: shortcut.Chord,
    split_position: SplitPosition,
    split_size_percent: u8,
    focus_up_shortcut: shortcut.Chord,
    focus_down_shortcut: shortcut.Chord,
    focus_left_shortcut: shortcut.Chord,
    focus_right_shortcut: shortcut.Chord,
    bell_alert: bool,
    vm_shell: []u8,
    templates_dir: ?[]u8,
    agents: []const []const u8,
    theme: []u8,
    config_path: ?[]u8 = null,

    /// @implements(CFG-HST-001.I2#c17e662a)
    /// @implements(CFG-HST-001.I3#3bbf643d)
    /// @implements(CFG-HST-001.S1#4262e7cf)
    pub fn defaults(allocator: std.mem.Allocator, env: Env) Error!HostConfig {
        const templates = try resolveTemplatesDir(allocator, env);
        errdefer {
            if (templates) |path| allocator.free(path);
        }
        const config_path = try resolveConfigPath(allocator, env);
        errdefer {
            if (config_path) |path| allocator.free(path);
        }
        const shell = try allocator.dupe(u8, "bash");
        errdefer allocator.free(shell);
        const theme = try allocator.dupe(u8, "auto");
        errdefer allocator.free(theme);
        const agents = try allocator.alloc([]const u8, default_agents.len);
        var filled: usize = 0;
        errdefer {
            for (agents[0..filled]) |agent| allocator.free(agent);
            allocator.free(agents);
        }
        for (default_agents, 0..) |name, i| {
            agents[i] = try allocator.dupe(u8, name);
            filled = i + 1;
        }
        return .{
            .host_shortcut = default_host_shortcut,
            .guest_shortcut = default_guest_shortcut,
            .split_shortcut = default_split_shortcut,
            .split_position = default_split_position,
            .split_size_percent = default_split_size_percent,
            .focus_up_shortcut = default_focus_up_shortcut,
            .focus_down_shortcut = default_focus_down_shortcut,
            .focus_left_shortcut = default_focus_left_shortcut,
            .focus_right_shortcut = default_focus_right_shortcut,
            .bell_alert = false,
            .vm_shell = shell,
            .templates_dir = templates,
            .agents = agents,
            .theme = theme,
            .config_path = config_path,
        };
    }

    /// Frees memory owned by the host configuration.
    pub fn deinit(self: *HostConfig, allocator: std.mem.Allocator) void {
        allocator.free(self.vm_shell);
        if (self.templates_dir) |path| allocator.free(path);
        if (self.agents.len > 0) {
            for (self.agents) |agent| allocator.free(agent);
            allocator.free(self.agents);
        }
        allocator.free(self.theme);
        if (self.config_path) |path| allocator.free(path);
        self.* = undefined;
    }
};

pub const Config = HostConfig;

/// @implements(CFG-HST-001.I1#5a598d39)
pub fn resolveConfigPath(allocator: std.mem.Allocator, env: Env) Error!?[]u8 {
    if (env.xdg_config_home.len != 0) {
        const base = std.mem.trimEnd(u8, env.xdg_config_home, "/");
        return try std.fmt.allocPrint(allocator, "{s}/perithek/config.json", .{base});
    }
    if (env.home.len != 0) {
        const base = std.mem.trimEnd(u8, env.home, "/");
        return try std.fmt.allocPrint(allocator, "{s}/.config/perithek/config.json", .{base});
    }
    return null;
}

/// @implements(CFG-HST-001.I3#3bbf643d)
pub fn resolveTemplatesDir(allocator: std.mem.Allocator, env: Env) Error!?[]u8 {
    if (env.xdg_config_home.len != 0) {
        const base = std.mem.trimEnd(u8, env.xdg_config_home, "/");
        return try std.fmt.allocPrint(allocator, "{s}/perithek/templates/", .{base});
    }
    if (env.home.len != 0) {
        const base = std.mem.trimEnd(u8, env.home, "/");
        return try std.fmt.allocPrint(allocator, "{s}/.config/perithek/templates/", .{base});
    }
    return null;
}

fn hasWhitespace(value: []const u8) bool {
    for (value) |c| {
        if (std.ascii.isWhitespace(c)) return true;
    }
    return false;
}

/// @implements(CFG-HST-001.I6#e36b829e)
fn validateVmShell(value: []const u8) Error!void {
    if (value.len == 0 or hasWhitespace(value)) return error.InvalidVmShell;
    security.input.validateHostPath(value) catch return error.InvalidVmShell;
}

/// @implements(CFG-HST-001.I6#e36b829e)
fn validateTemplatesDir(value: []const u8) Error!void {
    security.input.validateHostPath(value) catch return error.InvalidTemplatesDir;
}

/// Parses host JSON config. Unknown keys are rejected so secret values can
/// never be stored in the host config file.
///
/// @implements(CFG-HST-001#d194b18e)
/// @implements(CFG-HST-001.I2#c17e662a)
/// @implements(CFG-HST-001.I4#e6249189)
/// @implements(CFG-HST-001.I5#d78d89d1)
/// @implements(CFG-HST-001.I6#e36b829e)
/// @implements(CFG-HST-001.I7#707625c5)
pub fn parse(allocator: std.mem.Allocator, text: []const u8, env: Env) Error!HostConfig {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, text, .{
        .duplicate_field_behavior = .@"error",
        .ignore_unknown_fields = false,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.MalformedJson,
    };
    defer parsed.deinit();

    const object = switch (parsed.value) {
        .object => |*object| object,
        else => return error.WrongType,
    };

    var host: ?shortcut.Chord = null;
    var guest: ?shortcut.Chord = null;
    var split_shortcut: ?shortcut.Chord = null;
    var focus_up: ?shortcut.Chord = null;
    var focus_down: ?shortcut.Chord = null;
    var focus_left: ?shortcut.Chord = null;
    var focus_right: ?shortcut.Chord = null;
    var split_position: ?SplitPosition = null;
    var split_size: ?u8 = null;
    var bell: ?bool = null;
    var shell: ?[]const u8 = null;
    var templates: ?[]const u8 = null;
    var theme: ?[]const u8 = null;
    var agents_value: ?[]const []const u8 = null;
    var agents_storage: std.ArrayList([]const u8) = .empty;
    defer agents_storage.deinit(allocator);
    var seen_agents: std.StringHashMapUnmanaged(void) = .empty;
    defer seen_agents.deinit(allocator);

    var it = object.iterator();
    while (it.next()) |entry| {
        const key = entry.key_ptr.*;
        const value = entry.value_ptr.*;
        if (std.mem.eql(u8, key, "host_shortcut")) {
            host = try parseChordValue(value);
        } else if (std.mem.eql(u8, key, "guest_shortcut")) {
            guest = try parseChordValue(value);
        } else if (std.mem.eql(u8, key, "split_shortcut")) {
            split_shortcut = try parseChordValue(value);
        } else if (std.mem.eql(u8, key, "focus_up_shortcut")) {
            focus_up = try parseChordValue(value);
        } else if (std.mem.eql(u8, key, "focus_down_shortcut")) {
            focus_down = try parseChordValue(value);
        } else if (std.mem.eql(u8, key, "focus_left_shortcut")) {
            focus_left = try parseChordValue(value);
        } else if (std.mem.eql(u8, key, "focus_right_shortcut")) {
            focus_right = try parseChordValue(value);
        } else if (std.mem.eql(u8, key, "split_position")) {
            const text_value = switch (value) {
                .string => |s| s,
                else => return error.WrongType,
            };
            split_position = SplitPosition.parse(text_value) orelse return error.InvalidSplitPosition;
        } else if (std.mem.eql(u8, key, "split_size_percent")) {
            const integer = switch (value) {
                .integer => |n| n,
                else => return error.WrongType,
            };
            if (integer < @as(i64, min_split_size_percent) or
                integer > @as(i64, max_split_size_percent))
            {
                return error.InvalidSplitSizePercent;
            }
            split_size = @intCast(integer);
        } else if (std.mem.eql(u8, key, "bell_alert")) {
            bell = switch (value) {
                .bool => |b| b,
                else => return error.WrongType,
            };
        } else if (std.mem.eql(u8, key, "vm_shell")) {
            shell = switch (value) {
                .string => |s| s,
                else => return error.WrongType,
            };
        } else if (std.mem.eql(u8, key, "templates_dir")) {
            templates = switch (value) {
                .string => |s| s,
                else => return error.WrongType,
            };
        } else if (std.mem.eql(u8, key, "theme")) {
            theme = switch (value) {
                .string => |s| s,
                else => return error.WrongType,
            };
        } else if (std.mem.eql(u8, key, "agents")) {
            const array = switch (value) {
                .array => |arr| arr,
                else => return error.WrongType,
            };
            for (array.items) |item| {
                const name = switch (item) {
                    .string => |s| s,
                    else => return error.WrongType,
                };
                if (!isValidShellWrapperAgent(name)) return error.InvalidAgentName;
                if (seen_agents.contains(name)) return error.DuplicateAgentName;
                seen_agents.put(allocator, name, {}) catch return error.OutOfMemory;
                agents_storage.append(allocator, name) catch return error.OutOfMemory;
            }
            agents_value = agents_storage.items;
        } else {
            return error.UnknownKey;
        }
    }

    if (shell) |value| try validateVmShell(value);
    if (templates) |value| try validateTemplatesDir(value);
    if (theme) |value| {
        if (!isValidThemeName(value)) return error.InvalidThemeName;
    }

    var cfg = try HostConfig.defaults(allocator, env);
    errdefer cfg.deinit(allocator);

    if (host) |value| cfg.host_shortcut = value;
    if (guest) |value| cfg.guest_shortcut = value;
    if (split_shortcut) |value| cfg.split_shortcut = value;
    if (focus_up) |value| cfg.focus_up_shortcut = value;
    if (focus_down) |value| cfg.focus_down_shortcut = value;
    if (focus_left) |value| cfg.focus_left_shortcut = value;
    if (focus_right) |value| cfg.focus_right_shortcut = value;
    if (split_position) |value| cfg.split_position = value;
    if (split_size) |value| cfg.split_size_percent = value;
    if (bell) |value| cfg.bell_alert = value;
    if (theme) |value| {
        const copy = try allocator.dupe(u8, value);
        allocator.free(cfg.theme);
        cfg.theme = copy;
    }
    if (shell) |value| {
        const copy = try allocator.dupe(u8, value);
        allocator.free(cfg.vm_shell);
        cfg.vm_shell = copy;
    }
    if (templates) |value| {
        const copy = try allocator.dupe(u8, value);
        if (cfg.templates_dir) |old| allocator.free(old);
        cfg.templates_dir = copy;
    }
    if (agents_value) |value| {
        const owned = allocator.alloc([]const u8, value.len) catch return error.OutOfMemory;
        var filled: usize = 0;
        errdefer {
            for (owned[0..filled]) |agent| allocator.free(agent);
            allocator.free(owned);
        }
        for (value, 0..) |name, i| {
            owned[i] = allocator.dupe(u8, name) catch return error.OutOfMemory;
            filled = i + 1;
        }
        for (cfg.agents) |old| allocator.free(old);
        allocator.free(cfg.agents);
        cfg.agents = owned;
    }

    if (!shortcutsDistinct(&.{
        cfg.host_shortcut,
        cfg.guest_shortcut,
        cfg.split_shortcut,
        cfg.focus_up_shortcut,
        cfg.focus_down_shortcut,
        cfg.focus_left_shortcut,
        cfg.focus_right_shortcut,
    })) return error.DuplicateShortcut;
    return cfg;
}

fn parseChordValue(value: std.json.Value) Error!shortcut.Chord {
    const text_value = switch (value) {
        .string => |s| s,
        else => return error.WrongType,
    };
    return shortcut.Chord.parse(text_value) catch return error.InvalidShortcut;
}

fn shortcutsDistinct(chords: []const shortcut.Chord) bool {
    for (chords, 0..) |a, i| {
        for (chords[i + 1 ..]) |b| {
            if (a.eql(b)) return false;
        }
    }
    return true;
}

/// @implements(CFG-HST-001.I1#5a598d39)
/// @implements(CFG-HST-001.E1#ea4f0369)
/// @implements(CFG-HST-001.S2#b33ef902)
pub fn loadFromPath(
    io: std.Io,
    allocator: std.mem.Allocator,
    path: []const u8,
    env: Env,
) Error!HostConfig {
    const data = std.Io.Dir.cwd().readFileAlloc(
        io,
        path,
        allocator,
        .limited(max_config_bytes),
    ) catch |err| switch (err) {
        error.FileNotFound => {
            var cfg = try HostConfig.defaults(allocator, env);
            errdefer cfg.deinit(allocator);
            const owned_path = try allocator.dupe(u8, path);
            if (cfg.config_path) |old| allocator.free(old);
            cfg.config_path = owned_path;
            return cfg;
        },
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.ConfigUnreadable,
    };
    defer allocator.free(data);
    var cfg = try parse(allocator, data, env);
    errdefer cfg.deinit(allocator);
    const owned_path = try allocator.dupe(u8, path);
    if (cfg.config_path) |old| allocator.free(old);
    cfg.config_path = owned_path;
    return cfg;
}

/// Non-interactive CLI subcommands must dispatch before calling this loader
/// (CFG-HST-001.I7).
///
/// @implements(CFG-HST-001#d194b18e)
/// @implements(CFG-HST-001.I1#5a598d39)
/// @implements(CFG-HST-001.I2#c17e662a)
/// @implements(CFG-HST-001.I7#707625c5)
/// @implements(CFG-HST-001.S1#4262e7cf)
/// @implements(CFG-HST-001.S2#b33ef902)
pub fn load(io: std.Io, allocator: std.mem.Allocator, env: Env) Error!HostConfig {
    const path = try resolveConfigPath(allocator, env);
    defer {
        if (path) |p| allocator.free(p);
    }
    if (path) |p| return loadFromPath(io, allocator, p, env);
    return HostConfig.defaults(allocator, env);
}

/// Atomically persists `"theme"` to the host config file (`CFG-HST-001.I8`),
/// preserving all other configured JSON fields. Writes a temp file in the same
/// directory, fsyncs it, then renames it over the target.
/// @implements(CFG-HST-001.I8#a773fd09)
/// @implements(CFG-HST-001.I6#e36b829e)
pub fn saveTheme(
    io: std.Io,
    allocator: std.mem.Allocator,
    path: []const u8,
    theme_name: []const u8,
) Error!void {
    if (!isValidThemeName(theme_name)) return error.InvalidThemeName;
    try saveMutationAtomic(io, allocator, path, .{ .theme = theme_name });
}

/// Atomically persists split layout and shortcut settings to the host config
/// file (`CFG-HST-001.I8`), preserving all other configured JSON fields.
/// Validates that the resulting seven shortcuts remain pairwise distinct.
/// @implements(CFG-HST-001.I8#a773fd09)
/// @implements(CFG-HST-001.I6#e36b829e)
/// @implements(CFG-HST-001.I5#d78d89d1)
pub fn saveSettings(
    io: std.Io,
    allocator: std.mem.Allocator,
    path: []const u8,
    update: SettingsUpdate,
) Error!void {
    if (update.theme) |theme_name| {
        if (!isValidThemeName(theme_name)) return error.InvalidThemeName;
    }
    if (update.split_size_percent) |percent| {
        if (percent < min_split_size_percent or percent > max_split_size_percent) {
            return error.InvalidSplitSizePercent;
        }
    }
    try saveMutationAtomic(io, allocator, path, .{ .settings = update });
}

const ConfigMutation = union(enum) {
    theme: []const u8,
    settings: SettingsUpdate,
};

fn setStringField(
    object: *std.json.ObjectMap,
    arena_alloc: std.mem.Allocator,
    key: []const u8,
    value: []const u8,
) Error!void {
    if (object.getPtr(key)) |slot| {
        slot.* = .{ .string = value };
    } else {
        object.put(arena_alloc, key, .{ .string = value }) catch return error.OutOfMemory;
    }
}

fn setIntegerField(
    object: *std.json.ObjectMap,
    arena_alloc: std.mem.Allocator,
    key: []const u8,
    value: i64,
) Error!void {
    if (object.getPtr(key)) |slot| {
        slot.* = .{ .integer = value };
    } else {
        object.put(arena_alloc, key, .{ .integer = value }) catch return error.OutOfMemory;
    }
}

fn setChordField(
    object: *std.json.ObjectMap,
    arena_alloc: std.mem.Allocator,
    key: []const u8,
    chord: shortcut.Chord,
) Error!void {
    var buf: [shortcut.Chord.max_canonical_len]u8 = undefined;
    const canonical = chord.canonical(&buf);
    const owned = arena_alloc.dupe(u8, canonical) catch return error.OutOfMemory;
    try setStringField(object, arena_alloc, key, owned);
}

fn applySettingsUpdate(
    object: *std.json.ObjectMap,
    arena_alloc: std.mem.Allocator,
    update: SettingsUpdate,
) Error!void {
    if (update.host_shortcut) |chord| try setChordField(object, arena_alloc, "host_shortcut", chord);
    if (update.guest_shortcut) |chord| try setChordField(object, arena_alloc, "guest_shortcut", chord);
    if (update.split_shortcut) |chord| try setChordField(object, arena_alloc, "split_shortcut", chord);
    if (update.focus_up_shortcut) |chord| try setChordField(object, arena_alloc, "focus_up_shortcut", chord);
    if (update.focus_down_shortcut) |chord| try setChordField(object, arena_alloc, "focus_down_shortcut", chord);
    if (update.focus_left_shortcut) |chord| try setChordField(object, arena_alloc, "focus_left_shortcut", chord);
    if (update.focus_right_shortcut) |chord| try setChordField(object, arena_alloc, "focus_right_shortcut", chord);
    if (update.split_position) |position| {
        try setStringField(object, arena_alloc, "split_position", position.label());
    }
    if (update.split_size_percent) |percent| {
        try setIntegerField(object, arena_alloc, "split_size_percent", @intCast(percent));
    }
    if (update.theme) |theme_name| {
        try setStringField(object, arena_alloc, "theme", theme_name);
    }
}

const shortcut_keys = [_][]const u8{
    "host_shortcut",
    "guest_shortcut",
    "split_shortcut",
    "focus_up_shortcut",
    "focus_down_shortcut",
    "focus_left_shortcut",
    "focus_right_shortcut",
};

const default_shortcuts = [_]shortcut.Chord{
    default_host_shortcut,
    default_guest_shortcut,
    default_split_shortcut,
    default_focus_up_shortcut,
    default_focus_down_shortcut,
    default_focus_left_shortcut,
    default_focus_right_shortcut,
};

fn validateEffectiveConfig(object: *const std.json.ObjectMap) Error!void {
    var chords: [shortcut_keys.len]shortcut.Chord = undefined;
    for (shortcut_keys, 0..) |key, i| {
        if (object.get(key)) |value| {
            chords[i] = try parseChordValue(value);
        } else {
            chords[i] = default_shortcuts[i];
        }
    }
    if (!shortcutsDistinct(&chords)) return error.DuplicateShortcut;
    if (object.get("split_position")) |value| {
        const text = switch (value) {
            .string => |s| s,
            else => return error.WrongType,
        };
        if (SplitPosition.parse(text) == null) return error.InvalidSplitPosition;
    }
    if (object.get("split_size_percent")) |value| {
        const integer = switch (value) {
            .integer => |n| n,
            else => return error.WrongType,
        };
        if (integer < @as(i64, min_split_size_percent) or
            integer > @as(i64, max_split_size_percent))
        {
            return error.InvalidSplitSizePercent;
        }
    }
    if (object.get("theme")) |value| {
        const text = switch (value) {
            .string => |s| s,
            else => return error.WrongType,
        };
        if (!isValidThemeName(text)) return error.InvalidThemeName;
    }
    if (object.get("vm_shell")) |value| {
        const text = switch (value) {
            .string => |s| s,
            else => return error.WrongType,
        };
        try validateVmShell(text);
    }
    if (object.get("templates_dir")) |value| {
        const text = switch (value) {
            .string => |s| s,
            else => return error.WrongType,
        };
        try validateTemplatesDir(text);
    }
    if (object.get("bell_alert")) |value| {
        switch (value) {
            .bool => {},
            else => return error.WrongType,
        }
    }
    if (object.get("agents")) |value| {
        const array = switch (value) {
            .array => |arr| arr,
            else => return error.WrongType,
        };
        for (array.items, 0..) |item, i| {
            const name = switch (item) {
                .string => |s| s,
                else => return error.WrongType,
            };
            if (!isValidShellWrapperAgent(name)) return error.InvalidAgentName;
            for (array.items[0..i]) |prev| {
                if (std.mem.eql(u8, prev.string, name)) return error.DuplicateAgentName;
            }
        }
    }
}

fn saveMutationAtomic(
    io: std.Io,
    allocator: std.mem.Allocator,
    path: []const u8,
    mutation: ConfigMutation,
) Error!void {
    if (path.len == 0) return error.ConfigWriteFailed;
    const basename = std.fs.path.basename(path);
    if (basename.len == 0 or std.mem.eql(u8, basename, ".") or std.mem.eql(u8, basename, "..")) {
        return error.ConfigWriteFailed;
    }

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const arena_alloc = arena.allocator();

    var value: std.json.Value = .{ .object = .empty };
    const existing = std.Io.Dir.cwd().readFileAlloc(
        io,
        path,
        arena_alloc,
        .limited(max_config_bytes),
    ) catch |err| switch (err) {
        error.FileNotFound => null,
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.ConfigWriteFailed,
    };
    if (existing) |text| {
        value = std.json.parseFromSliceLeaky(std.json.Value, arena_alloc, text, .{
            .duplicate_field_behavior = .@"error",
            .ignore_unknown_fields = false,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.MalformedJson,
        };
    }
    const object = switch (value) {
        .object => |*map| map,
        else => return error.MalformedJson,
    };
    switch (mutation) {
        .theme => |theme_name| {
            try setStringField(object, arena_alloc, "theme", theme_name);
            try validateEffectiveConfig(object);
        },
        .settings => |update| {
            try applySettingsUpdate(object, arena_alloc, update);
            try validateEffectiveConfig(object);
        },
    }

    var out = std.Io.Writer.Allocating.init(arena_alloc);
    std.json.Stringify.value(value, .{ .whitespace = .indent_2 }, &out.writer) catch return error.OutOfMemory;
    out.writer.writeAll("\n") catch return error.OutOfMemory;
    const bytes = out.written();
    if (bytes.len > max_config_bytes) return error.ConfigWriteFailed;

    const dirname_raw = std.fs.path.dirname(path) orelse ".";
    const dirname = if (dirname_raw.len == 0) "." else dirname_raw;
    std.Io.Dir.cwd().createDirPath(io, dirname) catch return error.ConfigWriteFailed;

    var random_bytes: [8]u8 = undefined;
    io.random(&random_bytes);
    const temp_name = std.fmt.allocPrint(arena_alloc, ".{s}.tmp.{d}.{d}", .{
        basename,
        std.mem.readInt(u64, &random_bytes, .little),
        config_temp_counter.fetchAdd(1, .monotonic),
    }) catch return error.OutOfMemory;
    const temp_path = std.fs.path.join(arena_alloc, &.{ dirname, temp_name }) catch return error.OutOfMemory;

    var file = std.Io.Dir.cwd().createFile(io, temp_path, .{
        .exclusive = true,
        .truncate = true,
        .permissions = .fromMode(0o600),
    }) catch return error.ConfigWriteFailed;
    var file_open = true;
    var temp_exists = true;
    errdefer {
        if (file_open) file.close(io);
        if (temp_exists) std.Io.Dir.cwd().deleteFile(io, temp_path) catch |log_err| security.log.warn("failed to remove config temp file", log_err);
    }

    file.writeStreamingAll(io, bytes) catch return error.ConfigWriteFailed;
    file.sync(io) catch return error.ConfigWriteFailed;
    file.close(io);
    file_open = false;

    std.Io.Dir.cwd().rename(temp_path, std.Io.Dir.cwd(), path, io) catch return error.ConfigWriteFailed;
    temp_exists = false;
}

test "CFG-HST-001.I2 theme defaults to auto and validates built-in identifiers" {
    // @test(CFG-HST-001.I2#c17e662a)
    const allocator = std.testing.allocator;
    const env = Env{ .xdg_config_home = "/xdg", .home = "/home/u" };
    var defaults = try HostConfig.defaults(allocator, env);
    defer defaults.deinit(allocator);
    try std.testing.expectEqualStrings("auto", defaults.theme);

    for (builtin_theme_names) |name| {
        try std.testing.expect(isValidThemeName(name));
        const json = try std.fmt.allocPrint(allocator, "{{\"theme\":\"{s}\"}}", .{name});
        defer allocator.free(json);
        var cfg = try parse(allocator, json, env);
        defer cfg.deinit(allocator);
        try std.testing.expectEqualStrings(name, cfg.theme);
    }

    const invalid = [_][]const u8{ "", "Dark", "solarized", "dark ", "unknown" };
    for (invalid) |name| {
        try std.testing.expect(!isValidThemeName(name));
        const json = try std.fmt.allocPrint(allocator, "{{\"theme\":\"{s}\"}}", .{name});
        defer allocator.free(json);
        try std.testing.expectError(error.InvalidThemeName, parse(allocator, json, env));
    }
    try std.testing.expectError(error.WrongType, parse(allocator, "{\"theme\":1}", env));
    try std.testing.expectError(error.WrongType, parse(allocator, "{\"theme\":null}", env));
}

test "CFG-HST-001.I6 rejects unknown theme names via load error E1" {
    // @test(CFG-HST-001.E1#ea4f0369)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "perithek");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "perithek/config.json",
        .data = "{\"theme\":\"nonexistent-theme\"}",
    });
    const base = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer allocator.free(base);
    try std.testing.expectError(
        error.InvalidThemeName,
        load(std.testing.io, allocator, .{ .xdg_config_home = base }),
    );
}

test "CFG-HST-001.I8 saveTheme atomically updates theme and preserves all other fields" {
    // @test(CFG-HST-001.I8#a773fd09)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "perithek");
    const original =
        \\{
        \\  "host_shortcut": "Ctrl+Space",
        \\  "guest_shortcut": "Alt+V",
        \\  "bell_alert": true,
        \\  "vm_shell": "/bin/zsh",
        \\  "templates_dir": "/opt/tpl",
        \\  "agents": ["claude", "vibe", "pi"]
        \\}
    ;
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "perithek/config.json",
        .data = original,
    });
    const base = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer allocator.free(base);
    const path = try std.fmt.allocPrint(allocator, "{s}/perithek/config.json", .{base});
    defer allocator.free(path);

    try saveTheme(std.testing.io, allocator, path, "catppuccin-latte");
    var cfg = try load(std.testing.io, allocator, .{ .xdg_config_home = base });
    defer cfg.deinit(allocator);
    try std.testing.expectEqualStrings("catppuccin-latte", cfg.theme);
    var buf: [shortcut.Chord.max_canonical_len]u8 = undefined;
    try std.testing.expectEqualStrings("Ctrl+Space", cfg.host_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+V", cfg.guest_shortcut.canonical(&buf));
    try std.testing.expect(cfg.bell_alert);
    try std.testing.expectEqualStrings("/bin/zsh", cfg.vm_shell);
    try std.testing.expectEqualStrings("/opt/tpl", cfg.templates_dir.?);
    try std.testing.expectEqual(@as(usize, 3), cfg.agents.len);
    try std.testing.expectEqualStrings("vibe", cfg.agents[1]);

    // Updating an existing theme keeps a single key and no temp files remain.
    try saveTheme(std.testing.io, allocator, path, "nord");
    try saveTheme(std.testing.io, allocator, path, "auto");
    var cfg2 = try load(std.testing.io, allocator, .{ .xdg_config_home = base });
    defer cfg2.deinit(allocator);
    try std.testing.expectEqualStrings("auto", cfg2.theme);
    var dir = try tmp.dir.openDir(std.testing.io, "perithek", .{ .iterate = true });
    defer dir.close(std.testing.io);
    var entries: usize = 0;
    var it = dir.iterate();
    while (try it.next(std.testing.io)) |entry| {
        entries += 1;
        try std.testing.expectEqualStrings("config.json", entry.name);
    }
    try std.testing.expectEqual(@as(usize, 1), entries);
}

test "CFG-HST-001.I8 saveTheme creates missing config file and parent directories" {
    // @test(CFG-HST-001.I8#a773fd09)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer allocator.free(base);
    const path = try std.fmt.allocPrint(allocator, "{s}/perithek/config.json", .{base});
    defer allocator.free(path);
    try saveTheme(std.testing.io, allocator, path, "gruvbox-light");
    const data = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(4096));
    defer allocator.free(data);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, data, .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("gruvbox-light", parsed.value.object.get("theme").?.string);
}

test "CFG-HST-001.I8 and E2 saveTheme rejects invalid names and leaves malformed/failed targets intact" {
    // @test(CFG-HST-001.I8#a773fd09)
    // @test(CFG-HST-001.E1#ea4f0369)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer allocator.free(base);
    const path = try std.fmt.allocPrint(allocator, "{s}/config.json", .{base});
    defer allocator.free(path);

    try std.testing.expectError(
        error.InvalidThemeName,
        saveTheme(std.testing.io, allocator, path, "bogus"),
    );

    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "config.json", .data = "{\"theme\":" });
    try std.testing.expectError(
        error.MalformedJson,
        saveTheme(std.testing.io, allocator, path, "dark"),
    );
    const preserved = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(4096));
    defer allocator.free(preserved);
    try std.testing.expectEqualStrings("{\"theme\":", preserved);

    // A directory as target path fails cleanly without modifying it.
    try tmp.dir.createDirPath(std.testing.io, "dir-target");
    const dir_path = try std.fmt.allocPrint(allocator, "{s}/dir-target", .{base});
    defer allocator.free(dir_path);
    try std.testing.expectError(
        error.ConfigWriteFailed,
        saveTheme(std.testing.io, allocator, dir_path, "dark"),
    );
}

test "CFG-HST-001.I6 validates split position and split size percent" {
    // @test(CFG-HST-001.I6#e36b829e)
    const allocator = std.testing.allocator;
    const env = Env{ .xdg_config_home = "/xdg", .home = "/home/u" };
    const positions = [_]struct { text: []const u8, expected: SplitPosition }{
        .{ .text = "bottom", .expected = .bottom },
        .{ .text = "top", .expected = .top },
        .{ .text = "left", .expected = .left },
        .{ .text = "right", .expected = .right },
    };
    for (positions) |case| {
        const json = try std.fmt.allocPrint(allocator, "{{\"split_position\":\"{s}\"}}", .{case.text});
        defer allocator.free(json);
        var cfg = try parse(allocator, json, env);
        defer cfg.deinit(allocator);
        try std.testing.expectEqual(case.expected, cfg.split_position);
        try std.testing.expectEqualStrings(case.text, cfg.split_position.label());
    }
    const bad_positions = [_][]const u8{ "", "Bottom", "center", "left ", "vertical" };
    for (bad_positions) |text| {
        const json = try std.fmt.allocPrint(allocator, "{{\"split_position\":\"{s}\"}}", .{text});
        defer allocator.free(json);
        try std.testing.expectError(error.InvalidSplitPosition, parse(allocator, json, env));
    }
    try std.testing.expectError(error.WrongType, parse(allocator, "{\"split_position\":1}", env));
    try std.testing.expectError(error.WrongType, parse(allocator, "{\"split_position\":null}", env));

    const good_sizes = [_]u8{ 20, 21, 35, 69, 70 };
    for (good_sizes) |size| {
        const json = try std.fmt.allocPrint(allocator, "{{\"split_size_percent\":{d}}}", .{size});
        defer allocator.free(json);
        var cfg = try parse(allocator, json, env);
        defer cfg.deinit(allocator);
        try std.testing.expectEqual(size, cfg.split_size_percent);
    }
    const bad_sizes = [_][]const u8{ "0", "19", "71", "100", "-1" };
    for (bad_sizes) |size| {
        const json = try std.fmt.allocPrint(allocator, "{{\"split_size_percent\":{s}}}", .{size});
        defer allocator.free(json);
        try std.testing.expectError(error.InvalidSplitSizePercent, parse(allocator, json, env));
    }
    const bad_size_types = [_][]const u8{
        "35.0", "\"35\"", "true", "null", "[]", "{}",
    };
    for (bad_size_types) |value| {
        const json = try std.fmt.allocPrint(allocator, "{{\"split_size_percent\":{s}}}", .{value});
        defer allocator.free(json);
        try std.testing.expectError(error.WrongType, parse(allocator, json, env));
    }
}

test "CFG-HST-001.I2 parses all new split and focus shortcut keys" {
    // @test(CFG-HST-001.I2#c17e662a)
    const allocator = std.testing.allocator;
    const env = Env{ .xdg_config_home = "/xdg", .home = "/home/u" };
    const json =
        \\{
        \\  "host_shortcut": "Ctrl+Space",
        \\  "guest_shortcut": "Alt+V",
        \\  "split_shortcut": "Alt+S",
        \\  "split_position": "top",
        \\  "split_size_percent": 45,
        \\  "focus_up_shortcut": "Ctrl+Up",
        \\  "focus_down_shortcut": "Ctrl+Down",
        \\  "focus_left_shortcut": "Ctrl+Left",
        \\  "focus_right_shortcut": "Ctrl+Right",
        \\  "theme": "dark",
        \\  "bell_alert": true
        \\}
    ;
    var cfg = try parse(allocator, json, env);
    defer cfg.deinit(allocator);
    var buf: [shortcut.Chord.max_canonical_len]u8 = undefined;
    try std.testing.expectEqualStrings("Ctrl+Space", cfg.host_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+V", cfg.guest_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+S", cfg.split_shortcut.canonical(&buf));
    try std.testing.expectEqual(SplitPosition.top, cfg.split_position);
    try std.testing.expectEqual(@as(u8, 45), cfg.split_size_percent);
    try std.testing.expectEqualStrings("Ctrl+Up", cfg.focus_up_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Ctrl+Down", cfg.focus_down_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Ctrl+Left", cfg.focus_left_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Ctrl+Right", cfg.focus_right_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("dark", cfg.theme);
    try std.testing.expect(cfg.bell_alert);
}

test "CFG-HST-001.I8 saveSettings atomically updates split settings and shortcuts while preserving other fields" {
    // @test(CFG-HST-001.I8#a773fd09)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "perithek");
    const original =
        \\{
        \\  "host_shortcut": "Ctrl+Space",
        \\  "guest_shortcut": "Alt+V",
        \\  "split_shortcut": "Alt+S",
        \\  "split_position": "left",
        \\  "split_size_percent": 25,
        \\  "focus_up_shortcut": "Alt+Up",
        \\  "focus_down_shortcut": "Alt+Down",
        \\  "focus_left_shortcut": "Alt+Left",
        \\  "focus_right_shortcut": "Alt+Right",
        \\  "bell_alert": true,
        \\  "vm_shell": "/bin/zsh",
        \\  "templates_dir": "/opt/tpl",
        \\  "agents": ["claude", "vibe", "pi"],
        \\  "theme": "dark"
        \\}
    ;
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "perithek/config.json",
        .data = original,
    });
    const base = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer allocator.free(base);
    const path = try std.fmt.allocPrint(allocator, "{s}/perithek/config.json", .{base});
    defer allocator.free(path);

    try saveSettings(std.testing.io, allocator, path, .{
        .host_shortcut = try shortcut.Chord.parse("Ctrl+A"),
        .focus_right_shortcut = try shortcut.Chord.parse("Shift+Right"),
        .split_position = .right,
        .split_size_percent = 45,
        .theme = "nord",
    });
    var cfg = try load(std.testing.io, allocator, .{ .xdg_config_home = base });
    defer cfg.deinit(allocator);
    var buf: [shortcut.Chord.max_canonical_len]u8 = undefined;
    try std.testing.expectEqualStrings("Ctrl+A", cfg.host_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+V", cfg.guest_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+S", cfg.split_shortcut.canonical(&buf));
    try std.testing.expectEqual(SplitPosition.right, cfg.split_position);
    try std.testing.expectEqual(@as(u8, 45), cfg.split_size_percent);
    try std.testing.expectEqualStrings("Alt+Up", cfg.focus_up_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+Down", cfg.focus_down_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+Left", cfg.focus_left_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Shift+Right", cfg.focus_right_shortcut.canonical(&buf));
    try std.testing.expect(cfg.bell_alert);
    try std.testing.expectEqualStrings("/bin/zsh", cfg.vm_shell);
    try std.testing.expectEqualStrings("/opt/tpl", cfg.templates_dir.?);
    try std.testing.expectEqual(@as(usize, 3), cfg.agents.len);
    try std.testing.expectEqualStrings("vibe", cfg.agents[1]);
    try std.testing.expectEqualStrings("nord", cfg.theme);

    var dir = try tmp.dir.openDir(std.testing.io, "perithek", .{ .iterate = true });
    defer dir.close(std.testing.io);
    var entries: usize = 0;
    var it = dir.iterate();
    while (try it.next(std.testing.io)) |entry| {
        entries += 1;
        try std.testing.expectEqualStrings("config.json", entry.name);
    }
    try std.testing.expectEqual(@as(usize, 1), entries);
}

test "CFG-HST-001.I8 saveSettings creates missing config file and parent directories" {
    // @test(CFG-HST-001.I8#a773fd09)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer allocator.free(base);
    const path = try std.fmt.allocPrint(allocator, "{s}/perithek/config.json", .{base});
    defer allocator.free(path);
    try saveSettings(std.testing.io, allocator, path, .{
        .split_position = .top,
        .split_size_percent = 60,
        .split_shortcut = try shortcut.Chord.parse("Alt+D"),
    });
    var cfg = try load(std.testing.io, allocator, .{ .xdg_config_home = base });
    defer cfg.deinit(allocator);
    var buf: [shortcut.Chord.max_canonical_len]u8 = undefined;
    try std.testing.expectEqual(SplitPosition.top, cfg.split_position);
    try std.testing.expectEqual(@as(u8, 60), cfg.split_size_percent);
    try std.testing.expectEqualStrings("Alt+D", cfg.split_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+M", cfg.host_shortcut.canonical(&buf));
}

test "CFG-HST-001.I8 and E1 saveSettings rejects invalid updates and leaves malformed/failed targets intact" {
    // @test(CFG-HST-001.I8#a773fd09)
    // @test(CFG-HST-001.E1#ea4f0369)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer allocator.free(base);
    const path = try std.fmt.allocPrint(allocator, "{s}/config.json", .{base});
    defer allocator.free(path);
    const original =
        "{\"host_shortcut\":\"Ctrl+Space\",\"guest_shortcut\":\"Alt+V\",\"split_position\":\"left\",\"split_size_percent\":30,\"theme\":\"dark\"}";
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "config.json", .data = original });

    try std.testing.expectError(
        error.InvalidThemeName,
        saveSettings(std.testing.io, allocator, path, .{ .theme = "bogus" }),
    );
    try std.testing.expectError(
        error.InvalidSplitSizePercent,
        saveSettings(std.testing.io, allocator, path, .{ .split_size_percent = 19 }),
    );
    try std.testing.expectError(
        error.InvalidSplitSizePercent,
        saveSettings(std.testing.io, allocator, path, .{ .split_size_percent = 71 }),
    );
    try std.testing.expectError(
        error.DuplicateShortcut,
        saveSettings(std.testing.io, allocator, path, .{
            .split_shortcut = try shortcut.Chord.parse("Alt+V"),
        }),
    );
    try std.testing.expectError(
        error.DuplicateShortcut,
        saveSettings(std.testing.io, allocator, path, .{
            .host_shortcut = try shortcut.Chord.parse("Alt+V"),
        }),
    );
    try std.testing.expectError(
        error.DuplicateShortcut,
        saveSettings(std.testing.io, allocator, path, .{
            .focus_up_shortcut = try shortcut.Chord.parse("Alt+Down"),
        }),
    );
    const preserved = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(4096));
    defer allocator.free(preserved);
    try std.testing.expectEqualStrings(original, preserved);

    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "config.json", .data = "{\"theme\":" });
    try std.testing.expectError(
        error.MalformedJson,
        saveSettings(std.testing.io, allocator, path, .{ .split_position = .bottom }),
    );
    const malformed = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(4096));
    defer allocator.free(malformed);
    try std.testing.expectEqualStrings("{\"theme\":", malformed);

    try tmp.dir.createDirPath(std.testing.io, "dir-target");
    const dir_path = try std.fmt.allocPrint(allocator, "{s}/dir-target", .{base});
    defer allocator.free(dir_path);
    try std.testing.expectError(
        error.ConfigWriteFailed,
        saveSettings(std.testing.io, allocator, dir_path, .{ .split_position = .bottom }),
    );
    var base_dir = try tmp.dir.openDir(std.testing.io, ".", .{ .iterate = true });
    defer base_dir.close(std.testing.io);
    var base_it = base_dir.iterate();
    while (try base_it.next(std.testing.io)) |entry| {
        try std.testing.expect(std.mem.indexOf(u8, entry.name, ".tmp.") == null);
    }
}

test "CFG-HST-001.I8 OOM: saveSettings frees all allocations on failure" {
    // @test(CFG-HST-001.I8#a773fd09)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "perithek");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "perithek/config.json",
        .data = "{\"bell_alert\":true,\"agents\":[\"claude\",\"vibe\"],\"theme\":\"auto\",\"split_position\":\"left\",\"split_size_percent\":30,\"host_shortcut\":\"Ctrl+Space\",\"guest_shortcut\":\"Alt+V\"}",
    });
    const base = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer allocator.free(base);
    const path = try std.fmt.allocPrint(allocator, "{s}/perithek/config.json", .{base});
    defer allocator.free(path);
    const update = SettingsUpdate{
        .split_position = .right,
        .split_size_percent = 45,
        .focus_up_shortcut = try shortcut.Chord.parse("Ctrl+Up"),
        .theme = "nord",
    };
    const Runner = struct {
        fn run(a: std.mem.Allocator, p: []const u8, u: SettingsUpdate) !void {
            saveSettings(std.testing.io, a, p, u) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.TestUnexpectedResult,
            };
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Runner.run, .{ path, update });
}

test "CFG-HST-001.I1 resolves XDG config path with HOME fallback" {
    // @test(CFG-HST-001.I1#5a598d39)
    const allocator = std.testing.allocator;
    const xdg_path = (try resolveConfigPath(allocator, .{
        .xdg_config_home = "/xdg",
        .home = "/home/u",
    })).?;
    defer allocator.free(xdg_path);
    try std.testing.expectEqualStrings("/xdg/perithek/config.json", xdg_path);

    const home_path = (try resolveConfigPath(allocator, .{
        .xdg_config_home = "",
        .home = "/home/u",
    })).?;
    defer allocator.free(home_path);
    try std.testing.expectEqualStrings("/home/u/.config/perithek/config.json", home_path);

    const none = try resolveConfigPath(allocator, .{});
    try std.testing.expect(none == null);
}

test "CFG-HST-001.I1 property: XDG path wins and HOME fallback is well-formed" {
    // @test(CFG-HST-001.I1#5a598d39)
    const testutil = @import("testutil");
    const alphabet = "abcXYZ012/";
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            var base_buf: [24]u8 = undefined;
            const n = rng.intRangeAtMost(usize, 1, base_buf.len);
            for (0..n) |i| {
                base_buf[i] = alphabet[rng.uintLessThan(usize, alphabet.len)];
            }
            const base = base_buf[0..n];

            const xdg_path = (try resolveConfigPath(allocator, .{
                .xdg_config_home = base,
                .home = "/home/ignored",
            })).?;
            defer allocator.free(xdg_path);
            const expected = try std.fmt.allocPrint(
                allocator,
                "{s}/perithek/config.json",
                .{std.mem.trimEnd(u8, base, "/")},
            );
            defer allocator.free(expected);
            try std.testing.expectEqualStrings(expected, xdg_path);

            const home_path = (try resolveConfigPath(allocator, .{
                .xdg_config_home = "",
                .home = base,
            })).?;
            defer allocator.free(home_path);
            const expected_home = try std.fmt.allocPrint(
                allocator,
                "{s}/.config/perithek/config.json",
                .{std.mem.trimEnd(u8, base, "/")},
            );
            defer allocator.free(expected_home);
            try std.testing.expectEqualStrings(expected_home, home_path);
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "CFG-HST-001.I1 loads config from HOME fallback when XDG is empty" {
    // @test(CFG-HST-001.I1#5a598d39)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, ".config/perithek");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = ".config/perithek/config.json",
        .data = "{\"bell_alert\":true}",
    });
    const base = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer allocator.free(base);
    var cfg = try load(std.testing.io, allocator, .{ .xdg_config_home = "", .home = base });
    defer cfg.deinit(allocator);
    try std.testing.expect(cfg.bell_alert);
}

test "CFG-HST-001.I2 defaults and strict unknown-key rejection" {
    // @test(CFG-HST-001.I2#c17e662a)
    const allocator = std.testing.allocator;
    const env = Env{ .xdg_config_home = "/xdg", .home = "/home/u" };
    var cfg = try HostConfig.defaults(allocator, env);
    defer cfg.deinit(allocator);
    var buf: [shortcut.Chord.max_canonical_len]u8 = undefined;
    try std.testing.expectEqualStrings("Alt+M", cfg.host_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+I", cfg.guest_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+H", cfg.split_shortcut.canonical(&buf));
    try std.testing.expectEqual(SplitPosition.bottom, cfg.split_position);
    try std.testing.expectEqual(@as(u8, 35), cfg.split_size_percent);
    try std.testing.expectEqualStrings("Alt+Up", cfg.focus_up_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+Down", cfg.focus_down_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+Left", cfg.focus_left_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+Right", cfg.focus_right_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("auto", cfg.theme);
    try std.testing.expect(!cfg.bell_alert);
    try std.testing.expectEqualStrings("bash", cfg.vm_shell);
    try std.testing.expectEqualStrings("/xdg/perithek/templates/", cfg.templates_dir.?);

    var partial = try parse(allocator, "{\"bell_alert\":true}", env);
    defer partial.deinit(allocator);
    try std.testing.expectEqualStrings("Alt+M", partial.host_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+I", partial.guest_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+H", partial.split_shortcut.canonical(&buf));
    try std.testing.expectEqual(SplitPosition.bottom, partial.split_position);
    try std.testing.expectEqual(@as(u8, 35), partial.split_size_percent);
    try std.testing.expectEqualStrings("Alt+Up", partial.focus_up_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+Down", partial.focus_down_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+Left", partial.focus_left_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+Right", partial.focus_right_shortcut.canonical(&buf));
    try std.testing.expect(partial.bell_alert);
    try std.testing.expectEqualStrings("bash", partial.vm_shell);

    try std.testing.expectError(
        error.UnknownKey,
        parse(allocator, "{\"hostShortcut\":\"Alt+X\"}", env),
    );
    try std.testing.expectError(
        error.UnknownKey,
        parse(allocator, "{\"unknown\":1}", env),
    );
}

test "CFG-HST-001.I3 resolves templates directory with XDG and HOME fallback" {
    // @test(CFG-HST-001.I3#3bbf643d)
    const allocator = std.testing.allocator;
    const xdg_dir = (try resolveTemplatesDir(allocator, .{
        .xdg_config_home = "/xdg",
        .home = "/home/u",
    })).?;
    defer allocator.free(xdg_dir);
    try std.testing.expectEqualStrings("/xdg/perithek/templates/", xdg_dir);

    const home_dir = (try resolveTemplatesDir(allocator, .{
        .xdg_config_home = "",
        .home = "/home/u",
    })).?;
    defer allocator.free(home_dir);
    try std.testing.expectEqualStrings("/home/u/.config/perithek/templates/", home_dir);

    const none = try resolveTemplatesDir(allocator, .{});
    try std.testing.expect(none == null);

    var cfg = try HostConfig.defaults(allocator, .{});
    defer cfg.deinit(allocator);
    try std.testing.expect(cfg.templates_dir == null);
}

test "CFG-HST-001.I3 property: templates path mirrors config fallback rules" {
    // @test(CFG-HST-001.I3#3bbf643d)
    const testutil = @import("testutil");
    const alphabet = "abcXYZ012/";
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            var base_buf: [20]u8 = undefined;
            const n = rng.intRangeAtMost(usize, 1, base_buf.len);
            for (0..n) |i| {
                base_buf[i] = alphabet[rng.uintLessThan(usize, alphabet.len)];
            }
            const base = base_buf[0..n];
            const path = (try resolveTemplatesDir(allocator, .{
                .xdg_config_home = base,
                .home = "/home/ignored",
            })).?;
            defer allocator.free(path);
            const expected = try std.fmt.allocPrint(
                allocator,
                "{s}/perithek/templates/",
                .{std.mem.trimEnd(u8, base, "/")},
            );
            defer allocator.free(expected);
            try std.testing.expectEqualStrings(expected, path);

            const home_path = (try resolveTemplatesDir(allocator, .{
                .xdg_config_home = "",
                .home = base,
            })).?;
            defer allocator.free(home_path);
            const expected_home = try std.fmt.allocPrint(
                allocator,
                "{s}/.config/perithek/templates/",
                .{std.mem.trimEnd(u8, base, "/")},
            );
            defer allocator.free(expected_home);
            try std.testing.expectEqualStrings(expected_home, home_path);
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "CFG-HST-001.I5 rejects duplicate shortcuts after canonical normalization" {
    // @test(CFG-HST-001.I5#d78d89d1)
    const allocator = std.testing.allocator;
    const env = Env{ .xdg_config_home = "/xdg", .home = "/home/u" };
    const duplicates = [_][]const u8{
        "{\"host_shortcut\":\"Alt+H\",\"guest_shortcut\":\"alt+h\"}",
        "{\"host_shortcut\":\"CTRL+SPACE\",\"guest_shortcut\":\"ctrl+space\"}",
        "{\"host_shortcut\":\"Shift+F1\",\"guest_shortcut\":\"SHIFT+f1\"}",
        "{\"host_shortcut\":\"alt+i\"}",
        "{\"guest_shortcut\":\"alt+m\"}",
        "{\"split_shortcut\":\"alt+m\"}",
        "{\"split_shortcut\":\"ALT+UP\"}",
        "{\"focus_up_shortcut\":\"alt+down\"}",
        "{\"focus_down_shortcut\":\"Alt+Up\"}",
        "{\"focus_left_shortcut\":\"ALT+RIGHT\"}",
        "{\"focus_right_shortcut\":\"Alt+Left\"}",
        "{\"host_shortcut\":\"Alt+V\",\"split_shortcut\":\"ALT+v\"}",
        "{\"focus_down_shortcut\":\"Shift+Down\",\"focus_right_shortcut\":\"SHIFT+DOWN\"}",
    };
    for (duplicates) |json| {
        try std.testing.expectError(error.DuplicateShortcut, parse(allocator, json, env));
    }

    var cfg = try parse(
        allocator,
        "{\"host_shortcut\":\"Ctrl+Space\",\"guest_shortcut\":\"Alt+V\"}",
        env,
    );
    defer cfg.deinit(allocator);
    var buf: [shortcut.Chord.max_canonical_len]u8 = undefined;
    try std.testing.expectEqualStrings("Ctrl+Space", cfg.host_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+V", cfg.guest_shortcut.canonical(&buf));
}

test "CFG-HST-001.I5 property: differently cased duplicates always reject" {
    // @test(CFG-HST-001.I5#d78d89d1)
    const testutil = @import("testutil");
    const Runner = struct {
        const chords = [_][]const u8{
            "Alt+H",     "Alt+Space", "Alt+F12", "Ctrl+Space", "Ctrl+A",
            "Shift+Tab", "Shift+F12", "Alt+Up",  "Ctrl+Down",  "Shift+Left",
            "Alt+Right",
        };
        const keys = [_][]const u8{
            "host_shortcut",        "guest_shortcut",      "split_shortcut",
            "focus_up_shortcut",    "focus_down_shortcut", "focus_left_shortcut",
            "focus_right_shortcut",
        };
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const canonical = chords[rng.uintLessThan(usize, chords.len)];
            const key_a = keys[rng.uintLessThan(usize, keys.len)];
            var key_b_index = rng.uintLessThan(usize, keys.len);
            if (std.mem.eql(u8, key_a, keys[key_b_index])) {
                key_b_index = (key_b_index + 1) % keys.len;
            }
            const key_b = keys[key_b_index];
            var variant: std.ArrayList(u8) = .empty;
            defer variant.deinit(allocator);
            for (canonical) |b| {
                var out = b;
                if (std.ascii.isAlphabetic(b)) {
                    out = if (rng.uintLessThan(u8, 2) == 0)
                        std.ascii.toLower(b)
                    else
                        std.ascii.toUpper(b);
                }
                try variant.append(allocator, out);
            }
            const json = try std.fmt.allocPrint(
                allocator,
                "{{\"{s}\":\"{s}\",\"{s}\":\"{s}\"}}",
                .{ key_a, canonical, key_b, variant.items },
            );
            defer allocator.free(json);
            try std.testing.expectError(
                error.DuplicateShortcut,
                parse(allocator, json, .{ .xdg_config_home = "/xdg" }),
            );
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "CFG-HST-001.I6 validates vm_shell and templates_dir via security path rules" {
    // @test(CFG-HST-001.I6#e36b829e)
    const allocator = std.testing.allocator;
    const env = Env{ .xdg_config_home = "/xdg", .home = "/home/u" };
    var good = try parse(
        allocator,
        "{\"vm_shell\":\"/usr/bin/zsh\",\"templates_dir\":\"/opt/my tpl\"}",
        env,
    );
    defer good.deinit(allocator);
    try std.testing.expectEqualStrings("/usr/bin/zsh", good.vm_shell);
    try std.testing.expectEqualStrings("/opt/my tpl", good.templates_dir.?);

    const bad_shells = [_][]const u8{
        "{\"vm_shell\":\"bash -c\"}",
        "{\"vm_shell\":\"/bin/z sh\"}",
        "{\"vm_shell\":\"-sh\"}",
        "{\"vm_shell\":\"\"}",
        "{\"vm_shell\":\"/bin/\\u0000sh\"}",
        "{\"vm_shell\":\"/bin/\\u009bsh\"}",
    };
    for (bad_shells) |json| {
        try std.testing.expectError(error.InvalidVmShell, parse(allocator, json, env));
    }

    const bad_dirs = [_][]const u8{
        "{\"templates_dir\":\"\"}",
        "{\"templates_dir\":\"-tpl\"}",
        "{\"templates_dir\":\"/opt/\\u0000tpl\"}",
        "{\"templates_dir\":\"/opt/\\u009btpl\"}",
    };
    for (bad_dirs) |json| {
        try std.testing.expectError(error.InvalidTemplatesDir, parse(allocator, json, env));
    }
}

test "CFG-HST-001.I7 rejects secret-bearing config keys" {
    // @test(CFG-HST-001.I7#707625c5)
    const allocator = std.testing.allocator;
    const env = Env{ .xdg_config_home = "/xdg", .home = "/home/u" };
    const secret_keys = [_][]const u8{
        "secret", "secrets", "api_key", "token", "password",
    };
    for (secret_keys) |key| {
        const json = try std.fmt.allocPrint(allocator, "{{\"{s}\":\"value\"}}", .{key});
        defer allocator.free(json);
        try std.testing.expectError(error.UnknownKey, parse(allocator, json, env));
    }
    var cfg = try parse(allocator, "{\"bell_alert\":true}", env);
    defer cfg.deinit(allocator);
    try std.testing.expect(cfg.bell_alert);
}

test "CFG-HST-001.S1 missing config file loads all defaults" {
    // @test(CFG-HST-001.S1#4262e7cf)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer allocator.free(base);
    var cfg = try load(std.testing.io, allocator, .{
        .xdg_config_home = base,
        .home = "/home/ignored",
    });
    defer cfg.deinit(allocator);
    var buf: [shortcut.Chord.max_canonical_len]u8 = undefined;
    try std.testing.expectEqualStrings("Alt+M", cfg.host_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+I", cfg.guest_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+H", cfg.split_shortcut.canonical(&buf));
    try std.testing.expectEqual(SplitPosition.bottom, cfg.split_position);
    try std.testing.expectEqual(@as(u8, 35), cfg.split_size_percent);
    try std.testing.expectEqualStrings("Alt+Up", cfg.focus_up_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+Down", cfg.focus_down_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+Left", cfg.focus_left_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+Right", cfg.focus_right_shortcut.canonical(&buf));
    try std.testing.expect(!cfg.bell_alert);
    try std.testing.expectEqualStrings("bash", cfg.vm_shell);
    const expected_tpl = try std.fmt.allocPrint(allocator, "{s}/perithek/templates/", .{base});
    defer allocator.free(expected_tpl);
    try std.testing.expectEqualStrings(expected_tpl, cfg.templates_dir.?);
    try std.testing.expectEqual(@as(usize, default_agents.len), cfg.agents.len);
    for (default_agents, 0..) |expected, i| {
        try std.testing.expectEqualStrings(expected, cfg.agents[i]);
    }
    try std.testing.expect(cfg.agents.len >= 10);
}

test "CFG-HST-001.S2 loads all six configured values from JSON file" {
    // @test(CFG-HST-001.S2#b33ef902)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "perithek");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "perithek/config.json",
        .data =
        \\{
        \\  "host_shortcut": "Ctrl+Space",
        \\  "guest_shortcut": "Alt+V",
        \\  "bell_alert": true,
        \\  "vm_shell": "/bin/zsh",
        \\  "templates_dir": "/opt/tpl",
        \\  "agents": ["claude", "vibe", "pi"]
        \\}
        ,
    });
    const base = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer allocator.free(base);
    var cfg = try load(std.testing.io, allocator, .{ .xdg_config_home = base });
    defer cfg.deinit(allocator);
    var buf: [shortcut.Chord.max_canonical_len]u8 = undefined;
    try std.testing.expectEqualStrings("Ctrl+Space", cfg.host_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+V", cfg.guest_shortcut.canonical(&buf));
    try std.testing.expect(cfg.bell_alert);
    try std.testing.expectEqualStrings("/bin/zsh", cfg.vm_shell);
    try std.testing.expectEqualStrings("/opt/tpl", cfg.templates_dir.?);
    try std.testing.expectEqual(@as(usize, 3), cfg.agents.len);
    try std.testing.expectEqualStrings("claude", cfg.agents[0]);
    try std.testing.expectEqualStrings("vibe", cfg.agents[1]);
    try std.testing.expectEqualStrings("pi", cfg.agents[2]);
}

test "CFG-HST-001.E1 rejects unreadable, malformed, wrong-typed and invalid config" {
    // @test(CFG-HST-001.E1#ea4f0369)
    const allocator = std.testing.allocator;
    const env = Env{ .xdg_config_home = "/xdg", .home = "/home/u" };

    try std.testing.expectError(error.MalformedJson, parse(allocator, "{", env));
    try std.testing.expectError(error.MalformedJson, parse(allocator, "not json", env));
    try std.testing.expectError(
        error.MalformedJson,
        parse(allocator, "{\"bell_alert\":true,\"bell_alert\":false}", env),
    );

    try std.testing.expectError(error.WrongType, parse(allocator, "[]", env));
    try std.testing.expectError(error.WrongType, parse(allocator, "{\"bell_alert\":\"yes\"}", env));
    try std.testing.expectError(error.WrongType, parse(allocator, "{\"host_shortcut\":1}", env));
    try std.testing.expectError(error.WrongType, parse(allocator, "{\"vm_shell\":false}", env));
    try std.testing.expectError(error.WrongType, parse(allocator, "{\"templates_dir\":[]}", env));

    try std.testing.expectError(
        error.InvalidShortcut,
        parse(allocator, "{\"host_shortcut\":\"Shift+A\"}", env),
    );
    try std.testing.expectError(
        error.InvalidShortcut,
        parse(allocator, "{\"guest_shortcut\":\"Ctrl+M\"}", env),
    );
    try std.testing.expectError(
        error.DuplicateShortcut,
        parse(allocator, "{\"host_shortcut\":\"Alt+H\",\"guest_shortcut\":\"ALT+h\"}", env),
    );
    try std.testing.expectError(
        error.InvalidSplitPosition,
        parse(allocator, "{\"split_position\":\"center\"}", env),
    );
    try std.testing.expectError(
        error.InvalidSplitSizePercent,
        parse(allocator, "{\"split_size_percent\":19}", env),
    );
    try std.testing.expectError(
        error.InvalidSplitSizePercent,
        parse(allocator, "{\"split_size_percent\":71}", env),
    );
    try std.testing.expectError(
        error.InvalidVmShell,
        parse(allocator, "{\"vm_shell\":\"bash -c\"}", env),
    );
    try std.testing.expectError(
        error.InvalidTemplatesDir,
        parse(allocator, "{\"templates_dir\":\"\"}", env),
    );
    try std.testing.expectError(
        error.InvalidAgentName,
        parse(allocator, "{\"agents\":[\"bad name\"]}", env),
    );
    try std.testing.expectError(
        error.InvalidAgentName,
        parse(allocator, "{\"agents\":[\"if\"]}", env),
    );
    try std.testing.expectError(
        error.InvalidAgentName,
        parse(allocator, "{\"agents\":[\"perithek\"]}", env),
    );
    try std.testing.expectError(
        error.DuplicateAgentName,
        parse(allocator, "{\"agents\":[\"claude\",\"claude\"]}", env),
    );

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "perithek/config.json");
    const base = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer allocator.free(base);
    try std.testing.expectError(
        error.ConfigUnreadable,
        load(std.testing.io, allocator, .{ .xdg_config_home = base }),
    );
}

test "CFG-HST-001.I2 default agents and agents JSON parsing" {
    // @test(CFG-HST-001.I2#c17e662a)
    const allocator = std.testing.allocator;
    const env = Env{ .xdg_config_home = "/xdg", .home = "/home/u" };

    var cfg = try HostConfig.defaults(allocator, env);
    defer cfg.deinit(allocator);
    try std.testing.expectEqual(@as(usize, default_agents.len), cfg.agents.len);
    try std.testing.expectEqualStrings("claude", cfg.agents[0]);
    try std.testing.expectEqualStrings("opencode", cfg.agents[1]);
    try std.testing.expectEqualStrings("codex", cfg.agents[2]);

    var custom = try parse(allocator, "{\"agents\":[\"claude\",\"vibe\",\"pi\"]}", env);
    defer custom.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 3), custom.agents.len);
    try std.testing.expectEqualStrings("claude", custom.agents[0]);
    try std.testing.expectEqualStrings("vibe", custom.agents[1]);
    try std.testing.expectEqualStrings("pi", custom.agents[2]);

    // Empty array is valid and emits zero wrappers.
    var empty = try parse(allocator, "{\"agents\":[]}", env);
    defer empty.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), empty.agents.len);

    try std.testing.expectError(
        error.WrongType,
        parse(allocator, "{\"agents\":\"claude\"}", env),
    );
    try std.testing.expectError(
        error.WrongType,
        parse(allocator, "{\"agents\":[1]}", env),
    );
    try std.testing.expectError(
        error.WrongType,
        parse(allocator, "{\"agents\":[null]}", env),
    );
    try std.testing.expectError(
        error.WrongType,
        parse(allocator, "{\"agents\":{}}", env),
    );
}

test "CFG-HST-001.I6 validates agents as unique shell-safe identifiers" {
    // @test(CFG-HST-001.I6#e36b829e)
    const allocator = std.testing.allocator;
    const env = Env{ .xdg_config_home = "/xdg", .home = "/home/u" };

    const valid = [_][]const u8{
        "claude", "opencode", "vibe", "pi", "codex", "gemini-2", "a_b", "A1", "Z",
    };
    for (valid) |name| {
        try std.testing.expect(isValidShellWrapperAgent(name));
        const json = try std.fmt.allocPrint(allocator, "{{\"agents\":[\"{s}\"]}}", .{name});
        defer allocator.free(json);
        var cfg = try parse(allocator, json, env);
        defer cfg.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 1), cfg.agents.len);
        try std.testing.expectEqualStrings(name, cfg.agents[0]);
    }

    var max_buf: [63]u8 = @splat('b');
    max_buf[0] = 'a';
    try std.testing.expect(isValidShellWrapperAgent(max_buf[0..]));
    var too_long_buf: [64]u8 = @splat('b');
    too_long_buf[0] = 'a';
    try std.testing.expect(!isValidShellWrapperAgent(too_long_buf[0..]));

    const invalid = [_][]const u8{
        "",            "1abc",       "-lead",     "has space",
        "semi;colon",  "slash/name", "dollar$x",  "quote'x",
        "dot.name",    "colon:name", "tab\tname", "newline\nname",
        "caf\xc3\xa9", "perithek",   "Perithek",  "if",
        "then",        "else",       "elif",      "fi",
        "case",        "esac",       "for",       "while",
        "until",       "do",         "done",      "in",
        "function",    "select",     "time",      "coproc",
        "begin",       "end",        "switch",    "and",
        "or",          "not",        "break",     "continue",
        "return",      "exit",       "exec",      "eval",
        "command",     "builtin",    "source",    "set",
        "unset",       "export",     "local",     "readonly",
        "alias",       "unalias",    "cd",        "test",
        "true",        "false",      "repeat",    "foreach",
        "nocorrect",   "argparse",   "read",      "status",
        "string",
    };
    for (invalid) |name| {
        try std.testing.expect(!isValidShellWrapperAgent(name));
        const json = try std.fmt.allocPrint(allocator, "{{\"agents\":[\"{s}\"]}}", .{name});
        defer allocator.free(json);
        // JSON control escapes are not produced by fmt for raw tabs/newlines; skip
        // raw-control cases that produce invalid JSON (covered by property test).
        if (std.mem.indexOfAny(u8, name, "\t\n") != null) continue;
        try std.testing.expectError(error.InvalidAgentName, parse(allocator, json, env));
    }

    const duplicates = [_][]const u8{
        "{\"agents\":[\"claude\",\"claude\"]}",
        "{\"agents\":[\"vibe\",\"claude\",\"vibe\"]}",
        "{\"agents\":[\"claude\",\"opencode\",\"claude\"]}",
    };
    for (duplicates) |json| {
        try std.testing.expectError(error.DuplicateAgentName, parse(allocator, json, env));
    }
}

test "CFG-HST-001.I6 rejects zsh and fish reserved keywords" {
    // @test(CFG-HST-001.I6#e36b829e)
    const allocator = std.testing.allocator;
    const env = Env{ .xdg_config_home = "/xdg", .home = "/home/u" };
    const keywords = [_][]const u8{
        "repeat", "foreach", "nocorrect", "argparse", "read", "status", "string",
    };
    for (keywords) |name| {
        try std.testing.expect(!isValidShellWrapperAgent(name));
        const json = try std.fmt.allocPrint(allocator, "{{\"agents\":[\"{s}\"]}}", .{name});
        defer allocator.free(json);
        try std.testing.expectError(error.InvalidAgentName, parse(allocator, json, env));
    }
}

test "CFG-HST-001.I6 property: wrapper agent acceptance matches strict identifier rules" {
    // @test(CFG-HST-001.I6#e36b829e)
    const testutil = @import("testutil");
    const Runner = struct {
        var reserved_hits: usize = 0;
        var perithek_hits: usize = 0;

        fn check(_: std.mem.Allocator, rng: std.Random, iter: u32) !void {
            const alphabet = "abzAZ09_-./;: $'\"\x00\x1b\x7f\xc3\xa9\t\nfreptinhougk";
            var buf: [80]u8 = undefined;
            var n: usize = undefined;
            const mode: u8 = @intCast(iter % 4);
            if (mode == 0) {
                const keyword = reserved_shell_keywords[(iter / 4) % reserved_shell_keywords.len];
                @memcpy(buf[0..keyword.len], keyword);
                n = keyword.len;
                reserved_hits += 1;
            } else if (mode == 1) {
                const perithek_forms = [_][]const u8{ "perithek", "Perithek", "PERITHEK" };
                const form = perithek_forms[(iter / 4) % perithek_forms.len];
                @memcpy(buf[0..form.len], form);
                n = form.len;
                perithek_hits += 1;
            } else {
                n = rng.intRangeAtMost(usize, 0, 72);
                for (0..n) |i| {
                    buf[i] = alphabet[rng.uintLessThan(usize, alphabet.len)];
                }
            }
            const sample = buf[0..n];

            var expected = sample.len >= 1 and sample.len <= 63;
            if (expected) {
                if (!std.ascii.isAlphabetic(sample[0])) expected = false;
            }
            if (expected) {
                for (sample[1..]) |c| {
                    if (!(std.ascii.isAlphanumeric(c) or c == '-' or c == '_')) {
                        expected = false;
                        break;
                    }
                }
            }
            if (expected and std.ascii.eqlIgnoreCase(sample, "perithek")) expected = false;
            if (expected) {
                for (reserved_shell_keywords) |keyword| {
                    if (std.mem.eql(u8, sample, keyword)) {
                        expected = false;
                        break;
                    }
                }
            }
            try std.testing.expectEqual(expected, isValidShellWrapperAgent(sample));
        }
    };
    Runner.reserved_hits = 0;
    Runner.perithek_hits = 0;
    try testutil.forAll(testutil.default_seed, Runner.check);
    try std.testing.expect(Runner.reserved_hits > 0);
    try std.testing.expect(Runner.perithek_hits > 0);
}

test "CFG-HST-001.I8 OOM: saveTheme frees all allocations on failure" {
    // @test(CFG-HST-001.I8#a773fd09)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "perithek");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "perithek/config.json",
        .data = "{\"bell_alert\":true,\"agents\":[\"claude\",\"vibe\"],\"theme\":\"auto\"}",
    });
    const base = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer allocator.free(base);
    const path = try std.fmt.allocPrint(allocator, "{s}/perithek/config.json", .{base});
    defer allocator.free(path);
    const Runner = struct {
        fn run(a: std.mem.Allocator, p: []const u8) !void {
            saveTheme(std.testing.io, a, p, "nord") catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.TestUnexpectedResult,
            };
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Runner.run, .{path});
}

test "CFG-HST-001 OOM: parse with agents frees allocations on failure" {
    // @test(CFG-HST-001.I2#c17e662a)
    const env = Env{ .xdg_config_home = "/xdg", .home = "/home/u" };
    const Runner = struct {
        fn run(allocator: std.mem.Allocator, e: Env) !void {
            var cfg = try parse(
                allocator,
                "{\"host_shortcut\":\"Ctrl+Space\",\"guest_shortcut\":\"Alt+V\",\"split_shortcut\":\"Alt+S\",\"split_position\":\"top\",\"split_size_percent\":45,\"focus_up_shortcut\":\"Ctrl+Up\",\"focus_down_shortcut\":\"Ctrl+Down\",\"focus_left_shortcut\":\"Ctrl+Left\",\"focus_right_shortcut\":\"Ctrl+Right\",\"theme\":\"nord\",\"vm_shell\":\"/bin/zsh\",\"templates_dir\":\"/opt/tpl\",\"agents\":[\"claude\",\"vibe\",\"pi\"],\"bell_alert\":true}",
                e,
            );
            defer cfg.deinit(allocator);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Runner.run, .{env});
}

test "REVIEW-BUG config atomic save persists invalid vm_shell field" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "config.json",
        .data = "{\"vm_shell\":\"bash -c\"}",
    });
    const base = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer allocator.free(base);
    const path = try std.fmt.allocPrint(allocator, "{s}/config.json", .{base});
    defer allocator.free(path);
    try std.testing.expectError(
        error.InvalidVmShell,
        saveSettings(std.testing.io, allocator, path, .{ .split_position = .top }),
    );
}

test "REVIEW-BUG config saveTheme persists duplicate shortcuts" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "config.json",
        .data = "{\"host_shortcut\":\"Alt+H\"}",
    });
    const base = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer allocator.free(base);
    const path = try std.fmt.allocPrint(allocator, "{s}/config.json", .{base});
    defer allocator.free(path);
    try std.testing.expectError(
        error.DuplicateShortcut,
        saveTheme(std.testing.io, allocator, path, "dark"),
    );
}

test "REVIEW-BUG config saveMutationAtomic can write file larger than loader limit" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const shell_len = 1024 * 1024 - 32;
    const big_shell = try allocator.alloc(u8, shell_len);
    defer allocator.free(big_shell);
    big_shell[0] = '/';
    @memset(big_shell[1..], 'a');
    const json = try allocator.alloc(u8, shell_len + 32);
    defer allocator.free(json);
    const content = try std.fmt.bufPrint(json, "{{\"vm_shell\":\"{s}\"}}", .{big_shell});
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "config.json", .data = content });
    const base = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer allocator.free(base);
    const path = try std.fmt.allocPrint(allocator, "{s}/config.json", .{base});
    defer allocator.free(path);
    var initial = try loadFromPath(std.testing.io, allocator, path, .{ .xdg_config_home = base });
    initial.deinit(allocator);
    saveTheme(std.testing.io, allocator, path, "dark") catch return;
    var reloaded = try loadFromPath(std.testing.io, allocator, path, .{ .xdg_config_home = base });
    reloaded.deinit(allocator);
}
