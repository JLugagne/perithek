const std = @import("std");
const test_options = @import("test_options");

/// Default deterministic seed ("Perithek") so cached property runs are 100% reproducible.
pub const default_seed: u64 = 0x5065_7269_7468_656b;

/// Number of iterations configured via `-Dprop-iters=<N>` (default 200).
pub fn iterations() u32 {
    return test_options.prop_iters;
}

/// Deterministic PRNG helper for property-based tests (anti-Goodhart / fuzz-ready).
/// Every iteration receives `std.testing.allocator` so leaks fail immediately.
pub fn forAll(
    seed: u64,
    comptime body: fn (allocator: std.mem.Allocator, rng: std.Random, iter: u32) anyerror!void,
) !void {
    var prng = std.Random.DefaultPrng.init(seed);
    const rng = prng.random();
    const total = iterations();

    var iter: u32 = 0;
    while (iter < total) : (iter += 1) {
        body(std.testing.allocator, rng, iter) catch |err| {
            std.debug.print(
                "\n[prop] FAILED on iter={d}/{d} seed=0x{x}: {s}\n",
                .{ iter, total, seed, @errorName(err) },
            );
            return err;
        };
    }
}

/// Adversarial printable + control + ANSI + Unicode bidi alphabet for sanitizer & validator tests.
pub const adversarial_fragments = [_][]const u8{
    "\x1b[31m", // CSI color
    "\x1b]2;hijack\x07", // OSC 2 BEL
    "\x1b]2;hijack\x1b\\", // OSC 2 ST
    "\x07", // BEL
    "\x00", // NUL
    "\r\n", // CRLF
    "\xe2\x80\xae", // U+202E RLO bidi override
    "\xe2\x81\xa6", // U+2066 LRI bidi isolate
    "-flag", // leading hyphen flag injection
    "--force", // long flag injection
    ";rm -rf /", // shell metachars
    "$(id)", // subshell metachars
    "../escape", // path traversal
    "api.example.com", // clean hostname
    "my-sandbox_01", // clean sandbox name
};

/// Build a random adversarial string by concatenating 1..max_parts fragments into `buf`.
pub fn randomAdversarialString(
    allocator: std.mem.Allocator,
    rng: std.Random,
    max_parts: usize,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    const parts = rng.intRangeAtMost(usize, 1, @max(@as(usize, 1), max_parts));
    for (0..parts) |_| {
        const frag = adversarial_fragments[rng.uintLessThan(usize, adversarial_fragments.len)];
        try out.appendSlice(allocator, frag);
    }
    return out.toOwnedSlice(allocator);
}

test "testutil: deterministic forAll runs configured iterations with leak check" {
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const sample = try randomAdversarialString(allocator, rng, 6);
            defer allocator.free(sample);
            try std.testing.expect(sample.len > 0);
        }
    };
    try forAll(default_seed, Runner.check);
}
