const std = @import("std");
const security = @import("security");

/// Explicit domain error set for sandbox name resolution and validation.
pub const NameError = error{
    TooShort,
    TooLong,
    ReservedDefault,
    InvalidSyntax,
};

/// Minimum valid sandbox name length (SBX-NAM-001.I5).
pub const min_len = 2;
/// Maximum valid sandbox name length (SBX-NAM-001.I5).
pub const max_len = 63;

/// Fixed-capacity resolved sandbox name (at most `max_len` bytes).
pub const ResolvedName = struct {
    buf: [max_len]u8 = @splat(0),
    len: usize = 0,

    /// Returns the resolved name slice.
    pub fn slice(self: *const ResolvedName) []const u8 {
        return self.buf[0..self.len];
    }
};

/// Inputs for sandbox name resolution. `cli_name` is the exact `--name` value
/// and `sbxenv_name` is the merged local/inherited `sbxenv.yaml` name.
pub const ResolveOptions = struct {
    cli_name: ?[]const u8 = null,
    sbxenv_name: ?[]const u8 = null,
    agent: []const u8 = "",
    workdir_basename: []const u8 = "",
};

fn isLowerAlnum(c: u8) bool {
    return (c >= 'a' and c <= 'z') or (c >= '0' and c <= '9');
}

/// Validates a sandbox name against the full 2..63 syntax and reserved-name
/// rules without modifying it.
///
/// @implements(SBX-NAM-001#d13b4b82)
/// @implements(SBX-NAM-001.I5#a9ec4239)
/// @implements(SBX-NAM-001.E1#b96853db)
pub fn validate(name: []const u8) NameError!void {
    if (name.len < min_len) return error.TooShort;
    if (name.len > max_len) return error.TooLong;
    if (std.mem.eql(u8, name, "default")) return error.ReservedDefault;

    security.input.validateSandboxName(name) catch return error.InvalidSyntax;

    var it = std.mem.splitScalar(u8, name, '.');
    while (it.next()) |segment| {
        if (segment.len == 0) return error.InvalidSyntax;
        if (!isLowerAlnum(segment[0]) or !isLowerAlnum(segment[segment.len - 1])) {
            return error.InvalidSyntax;
        }
        for (segment) |c| {
            if (isLowerAlnum(c) or c == '-') continue;
            return error.InvalidSyntax;
        }
    }
}

const Builder = struct {
    out: ResolvedName = .{},
    has_segment: bool = false,
    segment_has_content: bool = false,
    pending_hyphen: bool = false,
    stopped: bool = false,

    fn feed(self: *Builder, bytes: []const u8) void {
        if (self.stopped) return;
        for (bytes) |raw| {
            if (raw == '.') {
                self.segment_has_content = false;
                self.pending_hyphen = false;
                continue;
            }
            const mapped = if (raw >= 'A' and raw <= 'Z') raw - 'A' + 'a' else raw;
            if (isLowerAlnum(mapped)) {
                if (!self.segment_has_content) {
                    const needed: usize = if (self.has_segment) 2 else 1;
                    if (self.out.len + needed > max_len) {
                        self.stopped = true;
                        return;
                    }
                    if (self.has_segment) {
                        self.out.buf[self.out.len] = '.';
                        self.out.len += 1;
                    }
                    self.has_segment = true;
                    self.segment_has_content = true;
                    self.pending_hyphen = false;
                    self.out.buf[self.out.len] = mapped;
                    self.out.len += 1;
                } else {
                    if (self.pending_hyphen) {
                        if (self.out.len + 2 > max_len) {
                            self.stopped = true;
                            return;
                        }
                        self.out.buf[self.out.len] = '-';
                        self.out.len += 1;
                        self.pending_hyphen = false;
                    }
                    if (self.out.len >= max_len) {
                        self.stopped = true;
                        return;
                    }
                    self.out.buf[self.out.len] = mapped;
                    self.out.len += 1;
                }
            } else if (self.segment_has_content) {
                self.pending_hyphen = true;
            }
        }
    }
};

/// Derives a normalized sandbox name from `<agent>-<workdir_basename>`.
///
/// @implements(SBX-NAM-001.I2#cafad499)
/// @implements(SBX-NAM-001.I3#60e1eebe)
/// @implements(SBX-NAM-001.I4#9aa766d3)
pub fn derive(agent: []const u8, workdir_basename: []const u8) NameError!ResolvedName {
    var builder = Builder{};
    builder.feed(agent);
    if (!builder.stopped) builder.feed("-");
    if (!builder.stopped) builder.feed(workdir_basename);

    var result = builder.out;
    while (result.len > 0 and
        (result.buf[result.len - 1] == '-' or result.buf[result.len - 1] == '.'))
    {
        result.len -= 1;
    }
    try validate(result.slice());
    return result;
}

fn validateAndCopy(name: []const u8) NameError!ResolvedName {
    try validate(name);
    var result = ResolvedName{};
    for (name, 0..) |c, i| result.buf[i] = c;
    result.len = name.len;
    return result;
}

/// Resolution precedence: explicit --name > merged sbxenv name > derived
/// "<agent>-<workdir_basename>". Explicit and configured names are validated
/// without silent modification.
///
/// @implements(SBX-NAM-001.I1#8a2c241b)
/// @implements(SBX-NAM-001.I2#cafad499)
/// @implements(SBX-NAM-001.E1#b96853db)
pub fn resolve(options: ResolveOptions) NameError!ResolvedName {
    if (options.cli_name) |name| return validateAndCopy(name);
    if (options.sbxenv_name) |name| return validateAndCopy(name);
    return derive(options.agent, options.workdir_basename);
}

test "SBX-NAM-001.S1 derives claude-my-app from /work/My__App!" {
    // @test(SBX-NAM-001.S1#3ffc807b)
    const name = try resolve(.{ .agent = "claude", .workdir_basename = "My__App!" });
    try std.testing.expectEqualStrings("claude-my-app", name.slice());
    try validate(name.slice());
}

test "SBX-NAM-001.S2 explicit --name is used exactly" {
    // @test(SBX-NAM-001.S2#323a60bf)
    const name = try resolve(.{
        .cli_name = "api-dev",
        .sbxenv_name = "from-yaml",
        .agent = "opencode",
        .workdir_basename = "My__App!",
    });
    try std.testing.expectEqualStrings("api-dev", name.slice());
    try validate(name.slice());
}

test "SBX-NAM-001.S3 truncates long basename and trims trailing punctuation" {
    // @test(SBX-NAM-001.S3#1bed0bde)
    const allocator = std.testing.allocator;
    const long_base = try allocator.alloc(u8, 80);
    defer allocator.free(long_base);
    @memset(long_base, 'a');
    const name = try resolve(.{ .agent = "claude", .workdir_basename = long_base });
    try std.testing.expect(name.slice().len <= max_len);
    try std.testing.expectEqual(@as(usize, max_len), name.slice().len);
    try validate(name.slice());

    const exact = try allocator.alloc(u8, 55);
    defer allocator.free(exact);
    @memset(exact, 'x');
    const boundary_base = try std.fmt.allocPrint(allocator, "{s}-tail", .{exact});
    defer allocator.free(boundary_base);
    const trimmed = try resolve(.{ .agent = "claude", .workdir_basename = boundary_base });
    try std.testing.expectEqual(@as(usize, 62), trimmed.slice().len);
    try std.testing.expect(trimmed.slice()[trimmed.slice().len - 1] != '-');
    try std.testing.expect(trimmed.slice()[trimmed.slice().len - 1] != '.');
    try validate(trimmed.slice());

    const dot_base = try std.fmt.allocPrint(allocator, "{s}.tail", .{exact});
    defer allocator.free(dot_base);
    const dot_trimmed = try resolve(.{ .agent = "claude", .workdir_basename = dot_base });
    try std.testing.expectEqual(@as(usize, 62), dot_trimmed.slice().len);
    try validate(dot_trimmed.slice());
}

test "SBX-NAM-001.I1 explicit --name is validated without normalization" {
    // @test(SBX-NAM-001.I1#8a2c241b)
    const exact = try resolve(.{
        .cli_name = "api-dev",
        .agent = "claude",
        .workdir_basename = "app",
    });
    try std.testing.expectEqualStrings("api-dev", exact.slice());
    try std.testing.expectError(
        error.InvalidSyntax,
        resolve(.{ .cli_name = "My-App", .agent = "claude", .workdir_basename = "app" }),
    );
}

test "SBX-NAM-001.I2 resolution precedence is --name over sbxenv over derivation" {
    // @test(SBX-NAM-001.I2#cafad499)
    const from_yaml = try resolve(.{
        .sbxenv_name = "configured-name",
        .agent = "claude",
        .workdir_basename = "My__App!",
    });
    try std.testing.expectEqualStrings("configured-name", from_yaml.slice());

    const derived = try resolve(.{ .agent = "Claude", .workdir_basename = "My__App!" });
    try std.testing.expectEqualStrings("claude-my-app", derived.slice());
}

test "SBX-NAM-001.I2 property: derived names are normalized and valid" {
    // @test(SBX-NAM-001.I2#cafad499)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const agent = try testutil.randomAdversarialString(allocator, rng, 4);
            defer allocator.free(agent);
            const base = try testutil.randomAdversarialString(allocator, rng, 6);
            defer allocator.free(base);
            const resolved = derive(agent, base) catch |err| switch (err) {
                error.TooShort, error.ReservedDefault => return,
                else => return err,
            };
            try validate(resolved.slice());
            const text = resolved.slice();
            try std.testing.expect(text.len >= min_len and text.len <= max_len);
            try std.testing.expect(std.mem.indexOf(u8, text, "--") == null);
            try std.testing.expect(std.mem.indexOf(u8, text, "..") == null);
            try std.testing.expect(text[text.len - 1] != '-' and text[text.len - 1] != '.');
            var it = std.mem.splitScalar(u8, text, '.');
            while (it.next()) |seg| {
                try std.testing.expect(seg.len > 0);
                try std.testing.expect(seg[0] != '-' and seg[seg.len - 1] != '-');
            }
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "SBX-NAM-001.I3 normalization collapses separators and drops empty segments" {
    // @test(SBX-NAM-001.I3#60e1eebe)
    const cases = [_]struct { agent: []const u8, base: []const u8, expected: []const u8 }{
        .{ .agent = "claude", .base = "My__App!", .expected = "claude-my-app" },
        .{ .agent = "Claude", .base = ".My..App.", .expected = "claude.my.app" },
        .{ .agent = "a--b", .base = "--c..d--", .expected = "a-b-c.d" },
        .{ .agent = "---", .base = "Valid", .expected = "valid" },
        .{ .agent = "my.agent", .base = "App", .expected = "my.agent-app" },
        .{ .agent = "x", .base = "_y_", .expected = "x-y" },
    };
    for (cases) |case| {
        const name = try derive(case.agent, case.base);
        try std.testing.expectEqualStrings(case.expected, name.slice());
    }
}

test "SBX-NAM-001.I4 truncation never leaves trailing hyphens or periods" {
    // @test(SBX-NAM-001.I4#9aa766d3)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const base = try testutil.randomAdversarialString(allocator, rng, 20);
            defer allocator.free(base);
            const resolved = derive("agent", base) catch |err| switch (err) {
                error.TooShort, error.ReservedDefault => return,
                else => return err,
            };
            const text = resolved.slice();
            try std.testing.expect(text.len <= max_len);
            try std.testing.expect(text[text.len - 1] != '-');
            try std.testing.expect(text[text.len - 1] != '.');
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "SBX-NAM-001.I5 validates sandbox name syntax" {
    // @test(SBX-NAM-001.I5#a9ec4239)
    try validate("api-dev");
    try validate("my.sandbox-2");
    try validate("ab");
    try validate("a.b.c");
    try validate("a--b");

    const invalid = [_][]const u8{
        "",
        "a",
        "default",
        "Default",
        "UPPER",
        "-lead",
        "trail-",
        ".lead",
        "trail.",
        "a..b",
        "a-.b",
        "a.-b",
        "a_b",
        "a b",
        "a@b",
        "a/b",
        "a\tb",
        "a\x1bb",
        "a\xc3\xa9",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    };
    for (invalid) |name| {
        const ok = if (validate(name)) |_| true else |_| false;
        if (ok) std.debug.print("expected invalid sandbox name: {s}\n", .{name});
        try std.testing.expect(!ok);
    }
}

test "SBX-NAM-001.I5 property: random printable names validate iff syntax holds" {
    // @test(SBX-NAM-001.I5#a9ec4239)
    const testutil = @import("testutil");
    const Runner = struct {
        fn referenceValid(name: []const u8) bool {
            if (name.len < min_len or name.len > max_len) return false;
            if (std.mem.eql(u8, name, "default")) return false;
            var segment_len: usize = 0;
            var last_alnum = false;
            for (name) |c| {
                if (c == '.') {
                    if (segment_len == 0 or !last_alnum) return false;
                    segment_len = 0;
                    last_alnum = false;
                    continue;
                }
                const alnum = (c >= 'a' and c <= 'z') or (c >= '0' and c <= '9');
                if (!alnum and c != '-') return false;
                if (segment_len == 0 and !alnum) return false;
                segment_len += 1;
                last_alnum = alnum;
            }
            return segment_len > 0 and last_alnum;
        }
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const sample = try testutil.randomAdversarialString(allocator, rng, 4);
            defer allocator.free(sample);
            try std.testing.expectEqual(
                referenceValid(sample),
                if (validate(sample)) |_| true else |_| false,
            );

            const alphabet = "ab01-.A_ ";
            var buf: [66]u8 = undefined;
            const len = rng.intRangeAtMost(usize, 0, buf.len);
            for (0..len) |i| buf[i] = alphabet[rng.uintLessThan(usize, alphabet.len)];
            const synth = buf[0..len];
            try std.testing.expectEqual(
                referenceValid(synth),
                if (validate(synth)) |_| true else |_| false,
            );
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "SBX-NAM-001.E1 rejects default, out-of-range and malformed names" {
    // @test(SBX-NAM-001.E1#b96853db)
    try std.testing.expectError(error.ReservedDefault, validate("default"));
    try std.testing.expectError(error.TooShort, validate("a"));
    var long_buf: [64]u8 = undefined;
    @memset(&long_buf, 'a');
    try std.testing.expectError(error.TooLong, validate(long_buf[0..]));
    try std.testing.expectError(error.InvalidSyntax, validate("Api-Dev"));
    try std.testing.expectError(error.InvalidSyntax, validate("-api"));
    try std.testing.expectError(error.InvalidSyntax, validate("api..dev"));

    try std.testing.expectError(
        error.ReservedDefault,
        resolve(.{ .cli_name = "default" }),
    );
    try std.testing.expectError(
        error.InvalidSyntax,
        resolve(.{ .cli_name = "Upper" }),
    );
    try std.testing.expectError(
        error.ReservedDefault,
        derive("default", ""),
    );
}
