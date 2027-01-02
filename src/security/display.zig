const std = @import("std");

const replacement_char = "\xEF\xBF\xBD";

fn skipCsiBytes(input: []const u8, start: usize) usize {
    var j = start;
    while (j < input.len) : (j += 1) {
        const c = input[j];
        if (c < 0x20 or c == 0x7F) continue;
        if (c >= 0x40 and c <= 0x7E) return j + 1;
        if (c > 0x7E) return j;
    }
    return input.len;
}

fn skipOscBytes(input: []const u8, start: usize) usize {
    var j = start;
    while (j < input.len) {
        if (input[j] == 0x07) return j + 1;
        if (input[j] == 0x1B and j + 1 < input.len and input[j + 1] == '\\') return j + 2;
        if (input[j] == 0xC2 and j + 1 < input.len and input[j + 1] == 0x9C) return j + 2;
        j += 1;
    }
    return input.len;
}

fn skipStringBytes(input: []const u8, start: usize) usize {
    var j = start;
    while (j < input.len) {
        if (input[j] == 0x1B and j + 1 < input.len and input[j + 1] == '\\') return j + 2;
        if (input[j] == 0xC2 and j + 1 < input.len and input[j + 1] == 0x9C) return j + 2;
        j += 1;
    }
    return input.len;
}

fn skipEscape(input: []const u8, start: usize) usize {
    if (start + 1 >= input.len) return input.len;
    const next = input[start + 1];
    switch (next) {
        '[' => return skipCsiBytes(input, start + 2),
        ']' => return skipOscBytes(input, start + 2),
        'P', '_', '^', 'X' => return skipStringBytes(input, start + 2),
        else => {},
    }
    // Only consume a final byte in 0x30..0x7E, either directly after ESC or
    // after zero or more intermediate bytes in 0x20..0x2F. Other bytes (ESC,
    // C0 controls, DEL, UTF-8 leads) belong to the next token and stay
    // available for subsequent processing.
    if (next >= 0x30 and next <= 0x7E) return start + 2;
    if (next >= 0x20 and next <= 0x2F) {
        var j = start + 1;
        while (j < input.len and input[j] >= 0x20 and input[j] <= 0x2F) : (j += 1) {}
        if (j < input.len and input[j] >= 0x30 and input[j] <= 0x7E) return j + 1;
        return j;
    }
    return start + 1;
}

fn sanitizeCore(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var i: usize = 0;
    while (i < input.len) {
        const b = input[i];
        if (b == 0x1B) {
            i = skipEscape(input, i);
            continue;
        }
        if (b < 0x80) {
            if (b < 0x20 or b == 0x7F) {
                i += 1;
                continue;
            }
            try out.append(allocator, b);
            i += 1;
            continue;
        }

        var decoded = false;
        const seq_len = std.unicode.utf8ByteSequenceLength(b) catch 0;
        if (seq_len > 0 and i + seq_len <= input.len) {
            if (std.unicode.utf8Decode(input[i .. i + seq_len])) |cp| {
                decoded = true;
                const seq_start = i;
                i += seq_len;
                if (cp >= 0x80 and cp <= 0x9F) {
                    switch (cp) {
                        0x90, 0x98, 0x9E, 0x9F => i = skipStringBytes(input, i),
                        0x9B => i = skipCsiBytes(input, i),
                        0x9D => i = skipOscBytes(input, i),
                        else => {},
                    }
                    continue;
                }
                if ((cp >= 0x202A and cp <= 0x202E) or (cp >= 0x2066 and cp <= 0x2069)) {
                    continue;
                }
                try out.appendSlice(allocator, input[seq_start..i]);
            } else |_| {}
        }
        if (!decoded) {
            try out.appendSlice(allocator, replacement_char);
            i += 1;
        }
    }

    return out.toOwnedSlice(allocator);
}

/// @implements(SEC-DSP-001#e4909470)
/// @implements(SEC-DSP-001.I1#537d2660)
/// @implements(SEC-DSP-001.I3#aa4cbbf9)
/// @implements(SEC-DSP-001.S1#85978d1f)
/// @implements(SEC-DSP-001.S2#4ee6ed03)
/// @implements(SEC-DSP-001.E1#827c213d)
pub fn sanitizeUiText(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    return sanitizeCore(allocator, input);
}

/// @implements(SEC-DSP-001.I2#602cb7ba)
/// @implements(SEC-DSP-001.S1#85978d1f)
/// @implements(SEC-DSP-001.S2#4ee6ed03)
pub fn sanitizeWindowTitle(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    return sanitizeCore(allocator, input);
}

/// @implements(SEC-DSP-001.I2#602cb7ba)
pub fn buildOsc2Title(allocator: std.mem.Allocator, raw_title: []const u8) ![]u8 {
    const inner = try sanitizeWindowTitle(allocator, raw_title);
    defer allocator.free(inner);

    const out = try allocator.alloc(u8, 4 + inner.len + 1);
    @memcpy(out[0..4], "\x1b]2;");
    @memcpy(out[4 .. 4 + inner.len], inner);
    out[out.len - 1] = 0x07;
    return out;
}

/// @implements(SEC-DSP-001.I3#aa4cbbf9)
pub fn passThroughRawVtStream(stream: []const u8) []const u8 {
    return stream;
}

fn forEachCodepoint(s: []const u8, comptime cb: fn (u21) bool) bool {
    if (!std.unicode.utf8ValidateSlice(s)) return false;
    var it = std.unicode.Utf8View.initUnchecked(s).iterator();
    while (it.nextCodepoint()) |cp| {
        if (!cb(cp)) return false;
    }
    return true;
}

test "SEC-DSP-001.I1 UI sanitization removes ANSI, controls and bidi overrides" {
    // @test(SEC-DSP-001.I1#537d2660)
    const input = "safe\x1b[31m red\x07\n\x7f\u{202E}txt\u{2066}";
    const out = try sanitizeUiText(std.testing.allocator, input);
    defer std.testing.allocator.free(out);
    try std.testing.expectEqualStrings("safe redtxt", out);
    try std.testing.expect(forEachCodepoint(out, struct {
        fn check(cp: u21) bool {
            return !(cp <= 0x1F or cp == 0x7F or (cp >= 0x80 and cp <= 0x9F) or
                (cp >= 0x202A and cp <= 0x202E) or (cp >= 0x2066 and cp <= 0x2069));
        }
    }.check));

    const testutil = @import("testutil");
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const sample = try testutil.randomAdversarialString(allocator, rng, 5);
            defer allocator.free(sample);
            const cleaned = try sanitizeUiText(allocator, sample);
            defer allocator.free(cleaned);
            try std.testing.expect(forEachCodepoint(cleaned, struct {
                fn ok(cp: u21) bool {
                    return !(cp <= 0x1F or cp == 0x7F or (cp >= 0x80 and cp <= 0x9F) or
                        (cp >= 0x202A and cp <= 0x202E) or (cp >= 0x2066 and cp <= 0x2069));
                }
            }.ok));
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "SEC-DSP-001.I2 window title strips ESC, BEL, ST, controls and bidi" {
    // @test(SEC-DSP-001.I2#602cb7ba)
    const raw = "title\x1b]2;evil\x07\x1b\\\u{2067}ok\n\x1b[31m";
    const title = try sanitizeWindowTitle(std.testing.allocator, raw);
    defer std.testing.allocator.free(title);
    try std.testing.expect(std.mem.indexOfScalar(u8, title, 0x1B) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, title, 0x07) == null);
    try std.testing.expect(std.mem.indexOf(u8, title, "\x1b\\") == null);
    try std.testing.expect(forEachCodepoint(title, struct {
        fn ok(cp: u21) bool {
            return !(cp <= 0x1F or cp == 0x7F or (cp >= 0x80 and cp <= 0x9F) or
                (cp >= 0x202A and cp <= 0x202E) or (cp >= 0x2066 and cp <= 0x2069));
        }
    }.ok));

    const full = try buildOsc2Title(std.testing.allocator, "hello\x1b]2;x\x07world");
    defer std.testing.allocator.free(full);
    try std.testing.expect(std.mem.startsWith(u8, full, "\x1b]2;"));
    try std.testing.expect(std.mem.endsWith(u8, full, "\x07"));
    const inner = full[4 .. full.len - 1];
    try std.testing.expect(std.mem.indexOfScalar(u8, inner, 0x1B) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, inner, 0x07) == null);

    const testutil = @import("testutil");
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const sample = try testutil.randomAdversarialString(allocator, rng, 5);
            defer allocator.free(sample);
            const cleaned = try sanitizeWindowTitle(allocator, sample);
            defer allocator.free(cleaned);
            try std.testing.expect(std.mem.indexOfScalar(u8, cleaned, 0x1B) == null);
            try std.testing.expect(std.mem.indexOfScalar(u8, cleaned, 0x07) == null);
            try std.testing.expect(std.mem.indexOf(u8, cleaned, "\x1b\\") == null);
            try std.testing.expect(forEachCodepoint(cleaned, struct {
                fn ok(cp: u21) bool {
                    return !(cp <= 0x1F or cp == 0x7F or (cp >= 0x80 and cp <= 0x9F) or
                        (cp >= 0x202A and cp <= 0x202E) or (cp >= 0x2066 and cp <= 0x2069));
                }
            }.ok));
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "SEC-DSP-001.I3 raw VT streams pass through unchanged" {
    // @test(SEC-DSP-001.I3#aa4cbbf9)
    const raw = "\x1b[31mred\x1b[0m\x1b]2;title\x07";
    var copy: [raw.len]u8 = undefined;
    @memcpy(&copy, raw);
    const passed = passThroughRawVtStream(&copy);
    try std.testing.expectEqualSlices(u8, raw, passed);
    const cleaned = try sanitizeUiText(std.testing.allocator, raw);
    defer std.testing.allocator.free(cleaned);
    try std.testing.expectEqualStrings("red", cleaned);
    try std.testing.expectEqualSlices(u8, raw, &copy);
}

test "SEC-DSP-001.S1 removes CSI sequence and BEL from policy log entry" {
    // @test(SEC-DSP-001.S1#85978d1f)
    const entry = "host \x1b[31mapi.example.com\x07 allowed";
    const ui = try sanitizeUiText(std.testing.allocator, entry);
    defer std.testing.allocator.free(ui);
    try std.testing.expectEqualStrings("host api.example.com allowed", ui);
    const title = try sanitizeWindowTitle(std.testing.allocator, entry);
    defer std.testing.allocator.free(title);
    try std.testing.expectEqualStrings("host api.example.com allowed", title);
}

test "SEC-DSP-001.S2 removes newline and carriage return from sandbox name" {
    // @test(SEC-DSP-001.S2#4ee6ed03)
    const name = "my\nsandbox\r";
    const ui = try sanitizeUiText(std.testing.allocator, name);
    defer std.testing.allocator.free(ui);
    try std.testing.expectEqualStrings("mysandbox", ui);
    const title = try sanitizeWindowTitle(std.testing.allocator, name);
    defer std.testing.allocator.free(title);
    try std.testing.expectEqualStrings("mysandbox", title);
}

test "SEC-DSP-001.E1 replaces invalid UTF-8 with U+FFFD after control removal" {
    // @test(SEC-DSP-001.E1#827c213d)
    const invalid = "ok\x07\xff\xc3(\xe2\x80";
    const out = try sanitizeUiText(std.testing.allocator, invalid);
    defer std.testing.allocator.free(out);
    try std.testing.expectEqualStrings("ok\u{FFFD}\u{FFFD}(\u{FFFD}\u{FFFD}", out);
    try std.testing.expect(std.unicode.utf8ValidateSlice(out));
}

test "SEC-DSP-001.I1 strips all 7-bit and 8-bit ANSI sequence families and prefixed ESC bytes" {
    // @test(SEC-DSP-001.I1#537d2660)
    const cases = [_]struct { input: []const u8, expected: []const u8 }{
        .{ .input = "\x1b\x1b[31mhello", .expected = "hello" },
        .{ .input = "\x1b\x1b]2;spoof\x07ok", .expected = "ok" },
        .{ .input = "\x1b\xC2\x9B31mhello", .expected = "hello" },
        // 7-bit families
        .{ .input = "a\x1b[31mb", .expected = "ab" },
        .{ .input = "a\x1b]2;payload\x07b", .expected = "ab" },
        .{ .input = "a\x1b]2;payload\x1b\\b", .expected = "ab" },
        .{ .input = "a\x1bPpayload\x1b\\b", .expected = "ab" },
        .{ .input = "a\x1bXpayload\x1b\\b", .expected = "ab" },
        .{ .input = "a\x1b^payload\x1b\\b", .expected = "ab" },
        .{ .input = "a\x1b_payload\x1b\\b", .expected = "ab" },
        // 8-bit C1 introducers with 7-bit or 8-bit ST
        .{ .input = "a\xC2\x9B31mb", .expected = "ab" },
        .{ .input = "a\xC2\x9D2;payload\x07b", .expected = "ab" },
        .{ .input = "a\xC2\x9D2;payload\xC2\x9Cb", .expected = "ab" },
        .{ .input = "a\xC2\x90payload\xC2\x9Cb", .expected = "ab" },
        .{ .input = "a\xC2\x98payload\x1b\\b", .expected = "ab" },
        .{ .input = "a\xC2\x9Epayload\x1b\\b", .expected = "ab" },
        .{ .input = "a\xC2\x9Fpayload\xC2\x9Cb", .expected = "ab" },
        // Double-ESC prefixed variants for each family
        .{ .input = "\x1b\x1bPpayload\x1b\\ok", .expected = "ok" },
        .{ .input = "\x1b\x1bXpayload\x1b\\ok", .expected = "ok" },
        .{ .input = "\x1b\x1b^payload\x1b\\ok", .expected = "ok" },
        .{ .input = "\x1b\x1b_payload\x1b\\ok", .expected = "ok" },
        .{ .input = "\x1b\xC2\x902;payload\xC2\x9Cok", .expected = "ok" },
        // Intermediates followed by a final byte
        .{ .input = "\x1b(Bok", .expected = "ok" },
        .{ .input = "\x1b#8ok", .expected = "ok" },
        .{ .input = "\x1b%Gok", .expected = "ok" },
    };
    for (cases) |case| {
        const ui = try sanitizeUiText(std.testing.allocator, case.input);
        defer std.testing.allocator.free(ui);
        try std.testing.expectEqualStrings(case.expected, ui);
        const title = try sanitizeWindowTitle(std.testing.allocator, case.input);
        defer std.testing.allocator.free(title);
        try std.testing.expectEqualStrings(case.expected, title);
    }
}

test "SEC-DSP-001.I1 property: ANSI-embedded sentinel payloads are completely stripped" {
    // @test(SEC-DSP-001.I1#537d2660)
    const testutil = @import("testutil");
    const Runner = struct {
        const Kind = enum { csi, osc, dcs, sos, pm, apc };
        const prefix = "SAFE-PREFIX:";
        const suffix = ":SAFE-SUFFIX";

        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const kinds = [_]Kind{ .csi, .osc, .dcs, .sos, .pm, .apc };
            const kind = kinds[rng.uintLessThan(usize, kinds.len)];
            const eight_bit = rng.boolean();
            const extra_esc = rng.boolean();

            var seq: std.ArrayList(u8) = .empty;
            defer seq.deinit(allocator);
            if (extra_esc) try seq.append(allocator, 0x1B);
            if (eight_bit) {
                const c1: u8 = switch (kind) {
                    .csi => 0x9B,
                    .osc => 0x9D,
                    .dcs => 0x90,
                    .sos => 0x98,
                    .pm => 0x9E,
                    .apc => 0x9F,
                };
                try seq.appendSlice(allocator, &.{ 0xC2, c1 });
            } else {
                try seq.append(allocator, 0x1B);
                try seq.append(allocator, switch (kind) {
                    .csi => '[',
                    .osc => ']',
                    .dcs => 'P',
                    .sos => 'X',
                    .pm => '^',
                    .apc => '_',
                });
            }

            const sentinel_len = rng.intRangeAtMost(usize, 8, 16);
            const sentinel_start = seq.items.len;
            if (kind == .csi) {
                // CSI parameter bytes 0x30..0x3F keep the sentinel inside the sequence.
                for (0..sentinel_len) |_| {
                    const params = "0123456789;";
                    try seq.append(allocator, params[rng.uintLessThan(usize, params.len)]);
                }
            } else {
                for (0..sentinel_len) |_| {
                    try seq.append(allocator, rng.intRangeAtMost(u8, 'a', 'z'));
                }
            }
            const sentinel_end = seq.items.len;

            if (kind == .csi) {
                const finals = "mHJK";
                try seq.append(allocator, finals[rng.uintLessThan(usize, finals.len)]);
            } else if (kind == .osc) {
                switch (rng.uintLessThan(u8, 3)) {
                    0 => try seq.append(allocator, 0x07),
                    1 => try seq.appendSlice(allocator, "\x1b\\"),
                    else => try seq.appendSlice(allocator, "\xC2\x9C"),
                }
            } else {
                if (rng.boolean()) {
                    try seq.appendSlice(allocator, "\x1b\\");
                } else {
                    try seq.appendSlice(allocator, "\xC2\x9C");
                }
            }

            const sentinel = seq.items[sentinel_start..sentinel_end];
            const input = try std.fmt.allocPrint(allocator, "{s}{s}{s}", .{ prefix, seq.items, suffix });
            defer allocator.free(input);

            const expected = prefix ++ suffix;
            const ui = try sanitizeUiText(allocator, input);
            defer allocator.free(ui);
            try std.testing.expectEqualStrings(expected, ui);
            try std.testing.expect(std.mem.indexOf(u8, ui, sentinel) == null);

            const title = try sanitizeWindowTitle(allocator, input);
            defer allocator.free(title);
            try std.testing.expectEqualStrings(expected, title);
            try std.testing.expect(std.mem.indexOf(u8, title, sentinel) == null);
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "REVIEW-BUG security CSI sanitization leaks tail after embedded control bytes" {
    const allocator = std.testing.allocator;
    for ([_][]const u8{ "\x07", "\x7f" }) |ctrl| {
        const input = try std.fmt.allocPrint(allocator, "safe\x1b[31{s};123456mSUFFIX", .{ctrl});
        defer allocator.free(input);
        const out = try sanitizeUiText(allocator, input);
        defer allocator.free(out);
        try std.testing.expectEqualStrings("safeSUFFIX", out);
    }
}
