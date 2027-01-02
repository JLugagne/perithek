const std = @import("std");

/// @implements(SEC-MEM-001.I3#1e8ef29b)
pub fn isSafeOptimizeMode(mode: std.builtin.OptimizeMode) bool {
    return mode == .debug or mode == .safe;
}

comptime {
    if (!isSafeOptimizeMode(@import("builtin").mode)) {
        @compileError("SEC-MEM-001.I3 requires a safe build profile (Debug or ReleaseSafe)");
    }
}

pub const submission_failed_message = "secret submission failed";
const redacted_marker = "[REDACTED]";

pub const SubmitError = error{SecretSubmissionFailed};

pub const Sink = struct {
    ctx: ?*anyopaque,
    writeFn: *const fn (ctx: ?*anyopaque, bytes: []const u8) anyerror!void,
    closeFn: *const fn (ctx: ?*anyopaque) void,

    pub fn write(self: Sink, bytes: []const u8) !void {
        return self.writeFn(self.ctx, bytes);
    }

    pub fn close(self: Sink) void {
        self.closeFn(self.ctx);
    }
};

/// @implements(SEC-MEM-001#88ae139f)
/// @implements(SEC-MEM-001.I1#40491d84)
/// @implements(SEC-MEM-001.S1#fd03acff)
/// @implements(SEC-MEM-001.S2#a8bf149d)
/// @implements(SEC-MEM-001.E1#c7020132)
pub fn SecretBuffer(comptime capacity: usize) type {
    return struct {
        const Self = @This();
        bytes: [capacity]u8 = @splat(0),
        len: usize = 0,

        pub fn init() Self {
            return .{};
        }

        pub fn deinit(self: *Self) void {
            self.wipe();
        }

        /// Zero the whole fixed-capacity backing store with std.crypto.secureZero.
        pub fn wipe(self: *Self) void {
            std.crypto.secureZero(u8, &self.bytes);
            self.len = 0;
        }

        /// Reuse zeroes the previous secret before copying the new value.
        pub fn set(self: *Self, value: []const u8) !void {
            self.wipe();
            if (value.len > capacity) return error.SecretTooLong;
            @memcpy(self.bytes[0..value.len], value);
            self.len = value.len;
        }

        pub fn cancel(self: *Self) void {
            self.wipe();
        }

        pub fn slice(self: *const Self) []const u8 {
            return self.bytes[0..self.len];
        }

        pub fn isWiped(self: *const Self) bool {
            for (self.bytes) |b| {
                if (b != 0) return false;
            }
            return self.len == 0;
        }

        /// Submit the secret through a stdin-style callback, close it, and wipe
        /// on every exit path. The error value never includes secret bytes.
        pub fn submit(self: *Self, sink: Sink) SubmitError!void {
            defer self.wipe();
            const result = sink.write(self.bytes[0..self.len]);
            sink.close();
            result catch return error.SecretSubmissionFailed;
        }
    };
}

pub const DefaultSecretBuffer = SecretBuffer(4096);

/// @implements(SEC-MEM-001.E1#c7020132)
pub fn failureMessage(_: anyerror) []const u8 {
    return submission_failed_message;
}

/// @implements(SEC-MEM-001.I2#aafd6d12)
pub fn secretLeaked(haystack: []const u8, secret: []const u8) bool {
    if (secret.len == 0) return false;
    return std.mem.indexOf(u8, haystack, secret) != null;
}

/// @implements(SEC-MEM-001.I2#aafd6d12)
/// @implements(SEC-MEM-001.I4#6da3b164)
pub fn redactSecret(allocator: std.mem.Allocator, text: []const u8, secret: []const u8) ![]u8 {
    if (secret.len == 0) return allocator.dupe(u8, text);

    const marker: []const u8 = if (std.mem.indexOf(u8, redacted_marker, secret) == null)
        redacted_marker
    else if (std.mem.indexOf(u8, "<redacted>", secret) == null)
        "<redacted>"
    else if (std.mem.indexOf(u8, "***", secret) == null)
        "***"
    else
        "";

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var i: usize = 0;
    while (i < text.len) {
        if (std.mem.indexOfPos(u8, text, i, secret)) |found| {
            try out.appendSlice(allocator, text[i..found]);
            try out.appendSlice(allocator, marker);
            i = found + secret.len;
        } else {
            try out.appendSlice(allocator, text[i..]);
            break;
        }
    }
    return out.toOwnedSlice(allocator);
}

test "SEC-MEM-001.I1 fixed-capacity buffer zeroes on wipe, reuse and deinit" {
    // @test(SEC-MEM-001.I1#40491d84)
    const Buffer = SecretBuffer(32);
    var buf = Buffer.init();
    try buf.set("first-secret");
    try std.testing.expectEqualStrings("first-secret", buf.slice());
    try buf.set("second");
    try std.testing.expectEqualStrings("second", buf.slice());
    for (buf.bytes[6..]) |b| {
        try std.testing.expectEqual(@as(u8, 0), b);
    }
    try std.testing.expect(buf.isWiped() == false);
    buf.wipe();
    try std.testing.expect(buf.isWiped());
    try std.testing.expectEqual(@as(usize, 0), buf.slice().len);
    try buf.set("abc");
    buf.deinit();
    try std.testing.expect(buf.isWiped());
    try buf.set("populated-secret");
    try std.testing.expect(!buf.isWiped());
    try std.testing.expectError(error.SecretTooLong, buf.set("012345678901234567890123456789012"));
    try std.testing.expect(buf.isWiped());

    const testutil = @import("testutil");
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            var local = Buffer.init();
            const length = rng.uintLessThan(usize, 33);
            var data: [32]u8 = undefined;
            rng.bytes(data[0..length]);
            try local.set(data[0..length]);
            try std.testing.expectEqualSlices(u8, data[0..length], local.slice());
            local.wipe();
            try std.testing.expect(local.isWiped());
            _ = allocator;
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "SEC-MEM-001.I2 secrets are absent from argv, logs and redacted diagnostics" {
    // @test(SEC-MEM-001.I2#aafd6d12)
    const secret = "tok_super_secret_123";
    const argv = [_][]const u8{ "sbx", "secret", "set", "OPENAI_API_KEY" };
    for (argv) |item| {
        try std.testing.expect(!secretLeaked(item, secret));
    }
    const log_line = "failed to set token tok_super_secret_123 for OPENAI_API_KEY";
    try std.testing.expect(secretLeaked(log_line, secret));
    const redacted = try redactSecret(std.testing.allocator, log_line, secret);
    defer std.testing.allocator.free(redacted);
    try std.testing.expect(!secretLeaked(redacted, secret));
    try std.testing.expectEqualStrings("failed to set token [REDACTED] for OPENAI_API_KEY", redacted);

    const testutil = @import("testutil");
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            var secret_bytes: [12]u8 = undefined;
            for (&secret_bytes) |*b| {
                b.* = rng.intRangeAtMost(u8, 'a', 'z');
            }
            const payload = try std.fmt.allocPrint(allocator, "log {s} tail {s}", .{ "prefix", secret_bytes });
            defer allocator.free(payload);
            const cleaned = try redactSecret(allocator, payload, &secret_bytes);
            defer allocator.free(cleaned);
            try std.testing.expect(!secretLeaked(cleaned, &secret_bytes));
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "SEC-MEM-001.I3 only Debug and ReleaseSafe optimize modes are allowed" {
    // @test(SEC-MEM-001.I3#1e8ef29b)
    try std.testing.expect(isSafeOptimizeMode(.debug));
    try std.testing.expect(isSafeOptimizeMode(.safe));
    try std.testing.expect(!isSafeOptimizeMode(.fast));
    try std.testing.expect(!isSafeOptimizeMode(.small));
    try std.testing.expect(isSafeOptimizeMode(@import("builtin").mode));
}

test "SEC-MEM-001.I4 unit tests use leak-checking testing allocator" {
    // @test(SEC-MEM-001.I4#6da3b164)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const sample = try testutil.randomAdversarialString(allocator, rng, 4);
            defer allocator.free(sample);
            const cleaned = try redactSecret(allocator, sample, "needle");
            defer allocator.free(cleaned);
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

const RecordingSink = struct {
    written: std.ArrayList(u8) = .empty,
    writes: usize = 0,
    closes: usize = 0,
    fail_after_write: bool = false,
    allocator: std.mem.Allocator,

    fn write(ctx: ?*anyopaque, bytes: []const u8) anyerror!void {
        const self: *RecordingSink = @ptrCast(@alignCast(ctx.?));
        self.writes += 1;
        if (self.fail_after_write) return error.BrokenPipe;
        try self.written.appendSlice(self.allocator, bytes);
    }

    fn close(ctx: ?*anyopaque) void {
        const self: *RecordingSink = @ptrCast(@alignCast(ctx.?));
        self.closes += 1;
    }

    fn sink(self: *RecordingSink) Sink {
        return .{ .ctx = self, .writeFn = write, .closeFn = close };
    }

    fn deinit(self: *RecordingSink) void {
        self.written.deinit(self.allocator);
    }
};

test "SEC-MEM-001.S1 submits via stdin callback, closes stdin and wipes buffer" {
    // @test(SEC-MEM-001.S1#fd03acff)
    var buf = SecretBuffer(64).init();
    const secret = "sk-live-very-secret";
    try buf.set(secret);
    var rec = RecordingSink{ .allocator = std.testing.allocator };
    defer rec.deinit();
    try buf.submit(rec.sink());
    try std.testing.expectEqualStrings(secret, rec.written.items);
    try std.testing.expectEqual(@as(usize, 1), rec.writes);
    try std.testing.expectEqual(@as(usize, 1), rec.closes);
    try std.testing.expect(buf.isWiped());
    try std.testing.expectEqual(@as(usize, 0), buf.slice().len);
}

test "SEC-MEM-001.S2 cancelling dialog wipes buffer immediately" {
    // @test(SEC-MEM-001.S2#a8bf149d)
    var buf = SecretBuffer(64).init();
    try buf.set("typed-secret");
    buf.cancel();
    try std.testing.expect(buf.isWiped());
    try std.testing.expectEqual(@as(usize, 0), buf.slice().len);
}

test "SEC-MEM-001.E1 failed stdin write still wipes and reports sanitized error" {
    // @test(SEC-MEM-001.E1#c7020132)
    var buf = SecretBuffer(64).init();
    try buf.set("sk-should-never-appear");
    var rec = RecordingSink{ .allocator = std.testing.allocator, .fail_after_write = true };
    defer rec.deinit();
    try std.testing.expectError(error.SecretSubmissionFailed, buf.submit(rec.sink()));
    try std.testing.expect(buf.isWiped());
    try std.testing.expectEqual(@as(usize, 1), rec.closes);
    const msg = failureMessage(error.SecretSubmissionFailed);
    try std.testing.expectEqualStrings("secret submission failed", msg);
    try std.testing.expect(std.mem.indexOf(u8, msg, "sk-should") == null);
}

test "REVIEW-BUG security redactSecret re-introduces secret contained in replacement marker" {
    const out = try redactSecret(std.testing.allocator, "token RED leaked", "RED");
    defer std.testing.allocator.free(out);
    try std.testing.expect(!secretLeaked(out, "RED"));
}
