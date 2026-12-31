const std = @import("std");

/// Explicit domain error set for shortcut chord parsing.
pub const Error = error{
    InvalidFormat,
    UnsupportedModifier,
    MissingKey,
    UnsupportedKey,
    ForbiddenShiftChord,
};

pub const Modifier = enum { alt, ctrl, shift };

pub const Kind = enum { char, space, tab, enter, function };

/// Directional arrow keys supported with `Alt`, `Ctrl`, or `Shift`.
pub const Arrow = enum { up, down, left, right };

pub const Key = struct {
    kind: Kind,
    value: u8 = 0,
    /// Non-null for directional arrow keys (`Up`, `Down`, `Left`, `Right`).
    arrow: ?Arrow = null,

    pub fn eql(a: Key, b: Key) bool {
        return a.kind == b.kind and a.value == b.value and a.arrow == b.arrow;
    }
};

pub const Chord = struct {
    modifier: Modifier,
    key: Key,

    pub const max_canonical_len = 16;

    /// @implements(CFG-HST-001.I4#e6249189)
    pub fn parse(text: []const u8) Error!Chord {
        const plus = std.mem.indexOfScalar(u8, text, '+') orelse return error.InvalidFormat;
        const modifier_text = text[0..plus];
        const key_text = text[plus + 1 ..];
        if (modifier_text.len == 0) return error.UnsupportedModifier;
        if (key_text.len == 0) return error.MissingKey;

        const modifier: Modifier = if (std.ascii.eqlIgnoreCase(modifier_text, "alt"))
            .alt
        else if (std.ascii.eqlIgnoreCase(modifier_text, "ctrl"))
            .ctrl
        else if (std.ascii.eqlIgnoreCase(modifier_text, "shift"))
            .shift
        else
            return error.UnsupportedModifier;

        const key = try parseKey(key_text, modifier);
        return .{ .modifier = modifier, .key = key };
    }

    pub fn eql(a: Chord, b: Chord) bool {
        return a.modifier == b.modifier and a.key.eql(b.key);
    }

    pub fn canonical(self: Chord, buf: *[max_canonical_len]u8) []const u8 {
        const modifier_text = switch (self.modifier) {
            .alt => "Alt",
            .ctrl => "Ctrl",
            .shift => "Shift",
        };
        var len: usize = 0;
        for (modifier_text) |c| {
            buf[len] = c;
            len += 1;
        }
        buf[len] = '+';
        len += 1;

        if (self.key.arrow) |arrow| {
            const name = switch (arrow) {
                .up => "Up",
                .down => "Down",
                .left => "Left",
                .right => "Right",
            };
            for (name) |c| {
                buf[len] = c;
                len += 1;
            }
            return buf[0..len];
        }

        switch (self.key.kind) {
            .char => {
                buf[len] = self.key.value;
                len += 1;
            },
            .space => {
                for ("Space") |c| {
                    buf[len] = c;
                    len += 1;
                }
            },
            .tab => {
                for ("Tab") |c| {
                    buf[len] = c;
                    len += 1;
                }
            },
            .enter => {
                for ("Enter") |c| {
                    buf[len] = c;
                    len += 1;
                }
            },
            .function => {
                buf[len] = 'F';
                len += 1;
                if (self.key.value >= 10) {
                    buf[len] = '0' + (self.key.value / 10);
                    len += 1;
                }
                buf[len] = '0' + (self.key.value % 10);
                len += 1;
            },
        }
        return buf[0..len];
    }
};

fn parseNamedKey(text: []const u8) ?Key {
    if (std.ascii.eqlIgnoreCase(text, "space")) return .{ .kind = .space };
    if (std.ascii.eqlIgnoreCase(text, "tab")) return .{ .kind = .tab };
    if (std.ascii.eqlIgnoreCase(text, "enter")) return .{ .kind = .enter };
    if (std.ascii.eqlIgnoreCase(text, "up")) return .{ .kind = .function, .arrow = .up };
    if (std.ascii.eqlIgnoreCase(text, "down")) return .{ .kind = .function, .arrow = .down };
    if (std.ascii.eqlIgnoreCase(text, "left")) return .{ .kind = .function, .arrow = .left };
    if (std.ascii.eqlIgnoreCase(text, "right")) return .{ .kind = .function, .arrow = .right };

    if (text.len >= 2 and text.len <= 3 and (text[0] == 'f' or text[0] == 'F')) {
        const digits = text[1..];
        if (digits[0] == '0') return null;
        for (digits) |c| {
            if (!std.ascii.isDigit(c)) return null;
        }
        const n = std.fmt.parseInt(u8, digits, 10) catch return null;
        if (n < 1 or n > 12) return null;
        return .{ .kind = .function, .value = n };
    }
    return null;
}

fn parseKey(text: []const u8, modifier: Modifier) Error!Key {
    if (parseNamedKey(text)) |named| {
        if (named.arrow != null) {
            return switch (modifier) {
                .alt, .ctrl, .shift => named,
            };
        }
        switch (modifier) {
            .alt => return named,
            .ctrl => switch (named.kind) {
                .space, .function => return named,
                else => return error.UnsupportedKey,
            },
            .shift => switch (named.kind) {
                .tab, .function => return named,
                else => return error.ForbiddenShiftChord,
            },
        }
    }

    if (text.len == 1) {
        const b = text[0];
        if (b < 0x21 or b > 0x7E) return error.UnsupportedKey;
        switch (modifier) {
            .alt => return .{
                .kind = .char,
                .value = if (std.ascii.isAlphabetic(b)) std.ascii.toUpper(b) else b,
            },
            .ctrl => {
                if (!std.ascii.isAlphabetic(b)) return error.UnsupportedKey;
                const upper = std.ascii.toUpper(b);
                if (upper == 'I' or upper == 'M') return error.UnsupportedKey;
                return .{ .kind = .char, .value = upper };
            },
            .shift => return error.ForbiddenShiftChord,
        }
    }
    return error.UnsupportedKey;
}

test "CFG-HST-001.I4 parses valid chords case-insensitively and rejects forbidden chords" {
    // @test(CFG-HST-001.I4#e6249189)
    var buf: [Chord.max_canonical_len]u8 = undefined;
    const valid = [_]struct { text: []const u8, canonical: []const u8 }{
        .{ .text = "Alt+H", .canonical = "Alt+H" },
        .{ .text = "alt+h", .canonical = "Alt+H" },
        .{ .text = "ALT+SPACE", .canonical = "Alt+Space" },
        .{ .text = "Alt+Tab", .canonical = "Alt+Tab" },
        .{ .text = "alt+enter", .canonical = "Alt+Enter" },
        .{ .text = "Alt+F12", .canonical = "Alt+F12" },
        .{ .text = "alt+~", .canonical = "Alt+~" },
        .{ .text = "Alt+Up", .canonical = "Alt+Up" },
        .{ .text = "alt+down", .canonical = "Alt+Down" },
        .{ .text = "ALT+LEFT", .canonical = "Alt+Left" },
        .{ .text = "Alt+right", .canonical = "Alt+Right" },
        .{ .text = "Ctrl+Space", .canonical = "Ctrl+Space" },
        .{ .text = "CTRL+a", .canonical = "Ctrl+A" },
        .{ .text = "ctrl+f1", .canonical = "Ctrl+F1" },
        .{ .text = "Ctrl+Up", .canonical = "Ctrl+Up" },
        .{ .text = "ctrl+down", .canonical = "Ctrl+Down" },
        .{ .text = "CTRL+LEFT", .canonical = "Ctrl+Left" },
        .{ .text = "Ctrl+right", .canonical = "Ctrl+Right" },
        .{ .text = "Shift+Tab", .canonical = "Shift+Tab" },
        .{ .text = "SHIFT+f12", .canonical = "Shift+F12" },
        .{ .text = "Shift+Up", .canonical = "Shift+Up" },
        .{ .text = "shift+down", .canonical = "Shift+Down" },
        .{ .text = "SHIFT+LEFT", .canonical = "Shift+Left" },
        .{ .text = "Shift+right", .canonical = "Shift+Right" },
        .{ .text = "Alt++", .canonical = "Alt++" },
    };
    for (valid) |case| {
        const chord = try Chord.parse(case.text);
        try std.testing.expectEqualStrings(case.canonical, chord.canonical(&buf));
    }

    const invalid = [_][]const u8{
        "",
        "Alt",
        "Alt+",
        "+H",
        "Meta+H",
        "Alt+H+J",
        "Alt+ ",
        "Alt+ A",
        "Alt+\x7f",
        "Ctrl+I",
        "Ctrl+i",
        "Ctrl+M",
        "Ctrl+m",
        "Ctrl+Tab",
        "Ctrl+Enter",
        "Ctrl+1",
        "Ctrl+!",
        "Ctrl+F0",
        "Ctrl+F13",
        "Shift+A",
        "Shift+a",
        "Shift+!",
        "Shift+Space",
        "Shift+Enter",
        "Shift+1",
        "Shift+I",
        "Alt+F0",
        "Alt+F13",
        "Alt+F01",
        "Alt+\xc3\xa9",
        "Alt+\n",
        "Up",
        "Down",
        "Left",
        "Right",
        "+Up",
        "Alt+Up+Down",
        "Alt+Upp",
        "Alt+ArrowUp",
        "Alt+Up ",
        "Meta+Up",
        "Ctrl+Up ",
        "Shift+Right ",
    };
    for (invalid) |text| {
        const ok = if (Chord.parse(text)) |_| true else |_| false;
        if (ok) std.debug.print("expected invalid shortcut: {s}\n", .{text});
        try std.testing.expect(!ok);
    }
}

test "CFG-HST-001.I4 property: randomized case variants canonicalize identically" {
    // @test(CFG-HST-001.I4#e6249189)
    const testutil = @import("testutil");
    const Runner = struct {
        const canonical_chords = [_][]const u8{
            "Alt+H",       "Alt+Space", "Alt+Tab",    "Alt+Enter",  "Alt+F1",
            "Alt+F12",     "Alt+~",     "Alt+Up",     "Alt+Down",   "Alt+Left",
            "Alt+Right",   "Ctrl+A",    "Ctrl+Space", "Ctrl+F1",    "Ctrl+F12",
            "Ctrl+Up",     "Ctrl+Down", "Ctrl+Left",  "Ctrl+Right", "Shift+Tab",
            "Shift+F1",    "Shift+F12", "Shift+Up",   "Shift+Down", "Shift+Left",
            "Shift+Right",
        };

        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const canonical = canonical_chords[rng.uintLessThan(usize, canonical_chords.len)];
            var changed: std.ArrayList(u8) = .empty;
            defer changed.deinit(allocator);
            for (canonical) |b| {
                var out = b;
                if (std.ascii.isAlphabetic(b)) {
                    out = if (rng.uintLessThan(u8, 2) == 0)
                        std.ascii.toLower(b)
                    else
                        std.ascii.toUpper(b);
                }
                try changed.append(allocator, out);
            }
            const chord = try Chord.parse(changed.items);
            var buf: [Chord.max_canonical_len]u8 = undefined;
            try std.testing.expectEqualStrings(canonical, chord.canonical(&buf));
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}
