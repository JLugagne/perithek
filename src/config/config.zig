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

pub const HostConfig = struct {
    host_shortcut: shortcut.Chord,
    guest_shortcut: shortcut.Chord,
    bell_alert: bool,
    vm_shell: []u8,
    templates_dir: ?[]u8,

    /// @implements(CFG-HST-001.I2#7c63cbed)
    /// @implements(CFG-HST-001.I3#3bbf643d)
    /// @implements(CFG-HST-001.S1#4262e7cf)
    pub fn defaults(allocator: std.mem.Allocator, env: Env) Error!HostConfig {
        const templates = try resolveTemplatesDir(allocator, env);
        errdefer {
            if (templates) |path| allocator.free(path);
        }
        const shell = try allocator.dupe(u8, "bash");
        errdefer allocator.free(shell);
        return .{
            .host_shortcut = default_host_shortcut,
            .guest_shortcut = default_guest_shortcut,
            .bell_alert = false,
            .vm_shell = shell,
            .templates_dir = templates,
        };
    }

    pub fn deinit(self: *HostConfig, allocator: std.mem.Allocator) void {
        allocator.free(self.vm_shell);
        if (self.templates_dir) |path| allocator.free(path);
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

/// @implements(CFG-HST-001.I6#05980353)
fn validateVmShell(value: []const u8) Error!void {
    if (value.len == 0 or hasWhitespace(value)) return error.InvalidVmShell;
    security.input.validateHostPath(value) catch return error.InvalidVmShell;
}

/// @implements(CFG-HST-001.I6#05980353)
fn validateTemplatesDir(value: []const u8) Error!void {
    security.input.validateHostPath(value) catch return error.InvalidTemplatesDir;
}

/// Parses host JSON config. Unknown keys are rejected so secret values can
/// never be stored in the host config file.
///
/// @implements(CFG-HST-001#cc93b1d3)
/// @implements(CFG-HST-001.I2#7c63cbed)
/// @implements(CFG-HST-001.I4#1882cda2)
/// @implements(CFG-HST-001.I5#dc6ee189)
/// @implements(CFG-HST-001.I6#05980353)
/// @implements(CFG-HST-001.I7#a516032a)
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

    if (cfg.host_shortcut.eql(cfg.guest_shortcut)) return error.DuplicateShortcut;
    return cfg;
}

/// @implements(CFG-HST-001.I1#5a598d39)
/// @implements(CFG-HST-001.E1#15aa43d0)
/// @implements(CFG-HST-001.S2#d6562ec3)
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
/// @implements(CFG-HST-001#cc93b1d3)
/// @implements(CFG-HST-001.I1#5a598d39)
/// @implements(CFG-HST-001.I2#7c63cbed)
/// @implements(CFG-HST-001.I7#a516032a)
/// @implements(CFG-HST-001.S1#4262e7cf)
/// @implements(CFG-HST-001.S2#d6562ec3)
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
    // @test(CFG-HST-001.I2#7c63cbed)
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
    // @test(CFG-HST-001.I6#05980353)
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
    // @test(CFG-HST-001.I7#a516032a)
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
}

test "CFG-HST-001.S2 loads all five configured values from JSON file" {
    // @test(CFG-HST-001.S2#d6562ec3)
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
        \\  "templates_dir": "/opt/tpl"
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
}

test "CFG-HST-001.E1 rejects unreadable, malformed, wrong-typed and invalid config" {
    // @test(CFG-HST-001.E1#15aa43d0)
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
