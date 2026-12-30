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
};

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
/// @implements(CFG-HST-001.I6#398543fb)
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

    /// @implements(CFG-HST-001.I2#915cc4fe)
    /// @implements(CFG-HST-001.I3#3bbf643d)
    /// @implements(CFG-HST-001.S1#4262e7cf)
    pub fn defaults(allocator: std.mem.Allocator, env: Env) Error!HostConfig {
        const templates = try resolveTemplatesDir(allocator, env);
        errdefer {
            if (templates) |path| allocator.free(path);
        }
        const shell = try allocator.dupe(u8, "bash");
        errdefer allocator.free(shell);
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

/// @implements(CFG-HST-001.I6#398543fb)
fn validateVmShell(value: []const u8) Error!void {
    if (value.len == 0 or hasWhitespace(value)) return error.InvalidVmShell;
    security.input.validateHostPath(value) catch return error.InvalidVmShell;
}

/// @implements(CFG-HST-001.I6#398543fb)
fn validateTemplatesDir(value: []const u8) Error!void {
    security.input.validateHostPath(value) catch return error.InvalidTemplatesDir;
}

/// Parses host JSON config. Unknown keys are rejected so secret values can
/// never be stored in the host config file.
///
/// @implements(CFG-HST-001#b6be93f3)
/// @implements(CFG-HST-001.I2#915cc4fe)
/// @implements(CFG-HST-001.I4#1882cda2)
/// @implements(CFG-HST-001.I5#dc6ee189)
/// @implements(CFG-HST-001.I6#398543fb)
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

    var cfg = try HostConfig.defaults(allocator, env);
    errdefer cfg.deinit(allocator);

    if (host) |value| cfg.host_shortcut = value;
    if (guest) |value| cfg.guest_shortcut = value;
    if (bell) |value| cfg.bell_alert = value;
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
/// @implements(CFG-HST-001.E1#5205c55f)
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
        error.FileNotFound => return HostConfig.defaults(allocator, env),
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.ConfigUnreadable,
    };
    defer allocator.free(data);
    return parse(allocator, data, env);
}

/// Non-interactive CLI subcommands must dispatch before calling this loader
/// (CFG-HST-001.I7).
///
/// @implements(CFG-HST-001#b6be93f3)
/// @implements(CFG-HST-001.I1#5a598d39)
/// @implements(CFG-HST-001.I2#915cc4fe)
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
    // @test(CFG-HST-001.I2#915cc4fe)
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
    // @test(CFG-HST-001.I6#398543fb)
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
    // @test(CFG-HST-001.E1#5205c55f)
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
    // @test(CFG-HST-001.I2#915cc4fe)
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
    // @test(CFG-HST-001.I6#398543fb)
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
    // @test(CFG-HST-001.I6#398543fb)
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
    // @test(CFG-HST-001.I6#398543fb)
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

test "CFG-HST-001 OOM: parse with agents frees allocations on failure" {
    // @test(CFG-HST-001.I2#915cc4fe)
    const env = Env{ .xdg_config_home = "/xdg", .home = "/home/u" };
    const Runner = struct {
        fn run(allocator: std.mem.Allocator, e: Env) !void {
            var cfg = try parse(allocator, "{\"agents\":[\"claude\",\"vibe\",\"pi\"],\"bell_alert\":true}", e);
            defer cfg.deinit(allocator);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Runner.run, .{env});
}
