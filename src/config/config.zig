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
    ConfigWriteFailed,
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
    .key = .{ .kind = .char, .value = 'H' },
};

pub const default_guest_shortcut = shortcut.Chord{
    .modifier = .alt,
    .key = .{ .kind = .char, .value = 'G' },
};

const max_config_bytes: usize = 1024 * 1024;

const max_agent_name_len: usize = 63;

const default_agents = [_][]const u8{ "claude", "opencode" };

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
/// @implements(CFG-HST-001.I6#55d659b1)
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
    bell_alert: bool,
    vm_shell: []u8,
    templates_dir: ?[]u8,
    agents: []const []const u8,
    theme: []u8,
    config_path: ?[]u8 = null,

    /// @implements(CFG-HST-001.I2#accaa3f9)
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

/// @implements(CFG-HST-001.I6#55d659b1)
fn validateVmShell(value: []const u8) Error!void {
    if (value.len == 0 or hasWhitespace(value)) return error.InvalidVmShell;
    security.input.validateHostPath(value) catch return error.InvalidVmShell;
}

/// @implements(CFG-HST-001.I6#55d659b1)
fn validateTemplatesDir(value: []const u8) Error!void {
    security.input.validateHostPath(value) catch return error.InvalidTemplatesDir;
}

/// Parses host JSON config. Unknown keys are rejected so secret values can
/// never be stored in the host config file.
///
/// @implements(CFG-HST-001#a4664efb)
/// @implements(CFG-HST-001.I2#accaa3f9)
/// @implements(CFG-HST-001.I4#1882cda2)
/// @implements(CFG-HST-001.I5#dc6ee189)
/// @implements(CFG-HST-001.I6#55d659b1)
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
            const text_value = switch (value) {
                .string => |s| s,
                else => return error.WrongType,
            };
            host = shortcut.Chord.parse(text_value) catch return error.InvalidShortcut;
        } else if (std.mem.eql(u8, key, "guest_shortcut")) {
            const text_value = switch (value) {
                .string => |s| s,
                else => return error.WrongType,
            };
            guest = shortcut.Chord.parse(text_value) catch return error.InvalidShortcut;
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

    if (cfg.host_shortcut.eql(cfg.guest_shortcut)) return error.DuplicateShortcut;
    return cfg;
}

/// @implements(CFG-HST-001.I1#5a598d39)
/// @implements(CFG-HST-001.E1#9eae27f6)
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
/// @implements(CFG-HST-001#a4664efb)
/// @implements(CFG-HST-001.I1#5a598d39)
/// @implements(CFG-HST-001.I2#accaa3f9)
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
/// @implements(CFG-HST-001.I8#473dd7de)
/// @implements(CFG-HST-001.I6#55d659b1)
pub fn saveTheme(
    io: std.Io,
    allocator: std.mem.Allocator,
    path: []const u8,
    theme_name: []const u8,
) Error!void {
    if (!isValidThemeName(theme_name)) return error.InvalidThemeName;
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
    if (object.getPtr("theme")) |slot| {
        slot.* = .{ .string = theme_name };
    } else {
        object.put(arena_alloc, "theme", .{ .string = theme_name }) catch return error.OutOfMemory;
    }

    var out = std.Io.Writer.Allocating.init(arena_alloc);
    std.json.Stringify.value(value, .{ .whitespace = .indent_2 }, &out.writer) catch return error.OutOfMemory;
    out.writer.writeAll("\n") catch return error.OutOfMemory;
    const bytes = out.written();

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
        if (temp_exists) std.Io.Dir.cwd().deleteFile(io, temp_path) catch {};
    }

    file.writeStreamingAll(io, bytes) catch return error.ConfigWriteFailed;
    file.sync(io) catch return error.ConfigWriteFailed;
    file.close(io);
    file_open = false;

    std.Io.Dir.cwd().rename(temp_path, std.Io.Dir.cwd(), path, io) catch return error.ConfigWriteFailed;
    temp_exists = false;
}

test "CFG-HST-001.I2 theme defaults to auto and validates built-in identifiers" {
    // @test(CFG-HST-001.I2#accaa3f9)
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
    // @test(CFG-HST-001.E1#9eae27f6)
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
    // @test(CFG-HST-001.I8#473dd7de)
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
    // @test(CFG-HST-001.I8#473dd7de)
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
    // @test(CFG-HST-001.I8#473dd7de)
    // @test(CFG-HST-001.E1#9eae27f6)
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
    // @test(CFG-HST-001.I2#accaa3f9)
    const allocator = std.testing.allocator;
    const env = Env{ .xdg_config_home = "/xdg", .home = "/home/u" };
    var cfg = try HostConfig.defaults(allocator, env);
    defer cfg.deinit(allocator);
    var buf: [shortcut.Chord.max_canonical_len]u8 = undefined;
    try std.testing.expectEqualStrings("Alt+H", cfg.host_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+G", cfg.guest_shortcut.canonical(&buf));
    try std.testing.expect(!cfg.bell_alert);
    try std.testing.expectEqualStrings("bash", cfg.vm_shell);
    try std.testing.expectEqualStrings("/xdg/perithek/templates/", cfg.templates_dir.?);

    var partial = try parse(allocator, "{\"bell_alert\":true}", env);
    defer partial.deinit(allocator);
    try std.testing.expectEqualStrings("Alt+H", partial.host_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+G", partial.guest_shortcut.canonical(&buf));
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
    // @test(CFG-HST-001.I5#dc6ee189)
    const allocator = std.testing.allocator;
    const env = Env{ .xdg_config_home = "/xdg", .home = "/home/u" };
    const duplicates = [_][]const u8{
        "{\"host_shortcut\":\"Alt+H\",\"guest_shortcut\":\"alt+h\"}",
        "{\"host_shortcut\":\"CTRL+SPACE\",\"guest_shortcut\":\"ctrl+space\"}",
        "{\"host_shortcut\":\"Shift+F1\",\"guest_shortcut\":\"SHIFT+f1\"}",
        "{\"host_shortcut\":\"alt+g\"}",
        "{\"guest_shortcut\":\"alt+h\"}",
    };
    for (duplicates) |json| {
        try std.testing.expectError(error.DuplicateShortcut, parse(allocator, json, env));
    }

    var cfg = try parse(
        allocator,
        "{\"host_shortcut\":\"Alt+H\",\"guest_shortcut\":\"Alt+V\"}",
        env,
    );
    defer cfg.deinit(allocator);
    var buf: [shortcut.Chord.max_canonical_len]u8 = undefined;
    try std.testing.expectEqualStrings("Alt+H", cfg.host_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+V", cfg.guest_shortcut.canonical(&buf));
}

test "CFG-HST-001.I5 property: differently cased duplicates always reject" {
    // @test(CFG-HST-001.I5#dc6ee189)
    const testutil = @import("testutil");
    const Runner = struct {
        const chords = [_][]const u8{
            "Alt+H", "Alt+Space", "Alt+F12", "Ctrl+Space", "Ctrl+A", "Shift+Tab", "Shift+F12",
        };
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const canonical = chords[rng.uintLessThan(usize, chords.len)];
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
                "{{\"host_shortcut\":\"{s}\",\"guest_shortcut\":\"{s}\"}}",
                .{ canonical, variant.items },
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
    // @test(CFG-HST-001.I6#55d659b1)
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
    try std.testing.expectEqualStrings("Alt+H", cfg.host_shortcut.canonical(&buf));
    try std.testing.expectEqualStrings("Alt+G", cfg.guest_shortcut.canonical(&buf));
    try std.testing.expect(!cfg.bell_alert);
    try std.testing.expectEqualStrings("bash", cfg.vm_shell);
    const expected_tpl = try std.fmt.allocPrint(allocator, "{s}/perithek/templates/", .{base});
    defer allocator.free(expected_tpl);
    try std.testing.expectEqualStrings(expected_tpl, cfg.templates_dir.?);
    try std.testing.expectEqual(@as(usize, 2), cfg.agents.len);
    try std.testing.expectEqualStrings("claude", cfg.agents[0]);
    try std.testing.expectEqualStrings("opencode", cfg.agents[1]);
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
    // @test(CFG-HST-001.E1#9eae27f6)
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
    // @test(CFG-HST-001.I2#accaa3f9)
    const allocator = std.testing.allocator;
    const env = Env{ .xdg_config_home = "/xdg", .home = "/home/u" };

    var cfg = try HostConfig.defaults(allocator, env);
    defer cfg.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), cfg.agents.len);
    try std.testing.expectEqualStrings("claude", cfg.agents[0]);
    try std.testing.expectEqualStrings("opencode", cfg.agents[1]);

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
    // @test(CFG-HST-001.I6#55d659b1)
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
    // @test(CFG-HST-001.I6#55d659b1)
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
    // @test(CFG-HST-001.I6#55d659b1)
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
    // @test(CFG-HST-001.I8#473dd7de)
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
    // @test(CFG-HST-001.I2#accaa3f9)
    const env = Env{ .xdg_config_home = "/xdg", .home = "/home/u" };
    const Runner = struct {
        fn run(allocator: std.mem.Allocator, e: Env) !void {
            var cfg = try parse(allocator, "{\"agents\":[\"claude\",\"vibe\",\"pi\"],\"bell_alert\":true}", e);
            defer cfg.deinit(allocator);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Runner.run, .{env});
}
