const std = @import("std");
const security = @import("security");

/// Maximum stored UTF-8 byte length of a loader status message.
pub const max_message_bytes: usize = 256;

/// Milliseconds per animated braille spinner frame (~12.5 FPS).
pub const frame_interval_ms: u64 = 80;

/// Smooth 10-frame Unicode braille spinner sequence.
pub const spinner_frames = [_][]const u8{
    "\u{280B}",
    "\u{2819}",
    "\u{2839}",
    "\u{2838}",
    "\u{283C}",
    "\u{2834}",
    "\u{2826}",
    "\u{2827}",
    "\u{2807}",
    "\u{280F}",
};

/// Compute the deterministic spinner frame index for a monotonic timestamp.
pub fn frameForMs(now_ms: u64) usize {
    return @intCast((now_ms / frame_interval_ms) % spinner_frames.len);
}

/// Return the spinner glyph for `frame`.
pub fn glyphForFrame(frame: usize) []const u8 {
    return spinner_frames[frame % spinner_frames.len];
}

fn utf8TruncateLen(text: []const u8, limit: usize) usize {
    if (text.len <= limit) return text.len;
    var i: usize = 0;
    while (i < text.len) {
        const seq = std.unicode.utf8ByteSequenceLength(text[i]) catch 1;
        if (i + seq > limit or i + seq > text.len) break;
        i += seq;
    }
    return i;
}

fn truncateRawForSanitize(raw: []const u8, limit: usize) []const u8 {
    if (raw.len <= limit) return raw;
    if (limit == 0) return raw[0..0];
    // Do not cut through a valid UTF-8 sequence at the byte cap: sanitizeUiText
    // would turn the orphaned leading bytes into U+FFFD replacement glyphs.
    var start = limit;
    const min_start = limit -| 3;
    while (start > min_start) {
        start -= 1;
        const b = raw[start];
        const seq_len = std.unicode.utf8ByteSequenceLength(b) catch continue;
        if (seq_len <= 1) return raw[0..limit];
        if (start + seq_len <= limit) return raw[0..limit];
        if (start + seq_len <= raw.len) {
            _ = std.unicode.utf8Decode(raw[start .. start + seq_len]) catch return raw[0..limit];
            return raw[0..start];
        }
        return raw[0..limit];
    }
    return raw[0..limit];
}

fn sanitizeIntoBuf(dest: *[max_message_bytes]u8, raw: []const u8) usize {
    const capped = truncateRawForSanitize(raw, 512);
    var scratch: [4096]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&scratch);
    const cleaned = security.display.sanitizeUiText(fba.allocator(), capped) catch {
        // Fallback: copy printable ASCII bytes only if scratch was somehow exhausted.
        var out_len: usize = 0;
        for (capped) |b| {
            if (out_len >= max_message_bytes) break;
            if (b >= 0x20 and b < 0x7f) {
                dest[out_len] = b;
                out_len += 1;
            }
        }
        return out_len;
    };
    const keep = utf8TruncateLen(cleaned, max_message_bytes);
    @memcpy(dest[0..keep], cleaned[0..keep]);
    return keep;
}

/// Pure, allocation-free loader display state held by modal dialogs for rendering.
pub const Display = struct {
    active: bool = false,
    buf: [max_message_bytes]u8 = @splat(0),
    len: usize = 0,
    frame: usize = 0,

    /// Set the active loader status message (sanitized for terminal display).
    pub fn set(self: *Display, raw: []const u8, frame: usize) void {
        self.len = sanitizeIntoBuf(&self.buf, raw);
        self.frame = frame % spinner_frames.len;
        self.active = self.len > 0;
    }

    /// Format and set the active loader status message without heap allocation.
    pub fn setFmt(self: *Display, frame: usize, comptime fmt: []const u8, args: anytype) void {
        var raw_buf: [512]u8 = undefined;
        const raw = std.fmt.bufPrint(&raw_buf, fmt, args) catch "Processing...";
        self.set(raw, frame);
    }

    /// Advance or update the displayed spinner frame while active.
    pub fn setFrame(self: *Display, frame: usize) void {
        self.frame = frame % spinner_frames.len;
    }

    /// Clear the active loader state.
    pub fn clear(self: *Display) void {
        self.active = false;
        self.len = 0;
    }

    /// True when an operation is currently in flight.
    pub fn isActive(self: *const Display) bool {
        return self.active and self.len > 0;
    }

    /// Current sanitized status message, or null when idle.
    pub fn message(self: *const Display) ?[]const u8 {
        if (!self.active or self.len == 0) return null;
        return self.buf[0..self.len];
    }

    /// Current spinner braille glyph.
    pub fn glyph(self: *const Display) []const u8 {
        return glyphForFrame(self.frame);
    }
};

const SpinLock = struct {
    locked: std.atomic.Value(bool) = .init(false),

    fn acquire(self: *SpinLock) void {
        while (self.locked.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
            std.atomic.spinLoopHint();
        }
    }

    fn release(self: *SpinLock) void {
        self.locked.store(false, .release);
    }
};

/// Thread-safe, zero-heap-allocation-under-lock progress channel allowing a
/// background dialog worker thread to publish live step descriptions to the
/// main TUI render loop.
pub const Progress = struct {
    lock: SpinLock = .{},
    active: bool = false,
    buf: [max_message_bytes]u8 = @splat(0),
    len: usize = 0,

    /// Publish a sanitized live status message from any thread.
    /// All sanitization happens into a stack buffer strictly outside the lock.
    pub fn set(self: *Progress, raw: []const u8) void {
        var staged: [max_message_bytes]u8 = @splat(0);
        const n = sanitizeIntoBuf(&staged, raw);
        self.lock.acquire();
        defer self.lock.release();
        @memcpy(self.buf[0..n], staged[0..n]);
        self.len = n;
        self.active = n > 0;
    }

    /// Format and publish a sanitized live status message from any thread.
    pub fn setFmt(self: *Progress, comptime fmt: []const u8, args: anytype) void {
        var raw_buf: [512]u8 = undefined;
        const raw = std.fmt.bufPrint(&raw_buf, fmt, args) catch "Processing...";
        self.set(raw);
    }

    /// Mark the progress channel idle.
    pub fn clear(self: *Progress) void {
        self.lock.acquire();
        defer self.lock.release();
        self.active = false;
        self.len = 0;
    }

    /// Copy the current active status message into `out`, returning a slice or null.
    pub fn snapshot(self: *Progress, out: *[max_message_bytes]u8) ?[]const u8 {
        self.lock.acquire();
        defer self.lock.release();
        if (!self.active or self.len == 0) return null;
        const n = self.len;
        @memcpy(out[0..n], self.buf[0..n]);
        return out[0..n];
    }

    /// Sync the latest progress message and timestamp-derived spinner frame into `display`.
    pub fn syncToDisplay(self: *Progress, display: *Display, now_ms: u64) void {
        var buf: [max_message_bytes]u8 = undefined;
        if (self.snapshot(&buf)) |msg| {
            display.set(msg, frameForMs(now_ms));
        } else {
            display.clear();
        }
    }
};

// ============================================================================
// Tests
// ============================================================================

test "tui.loader: spinner frames cycle deterministically with monotonic time" {
    try std.testing.expectEqual(@as(usize, 0), frameForMs(0));
    try std.testing.expectEqual(@as(usize, 0), frameForMs(frame_interval_ms - 1));
    try std.testing.expectEqual(@as(usize, 1), frameForMs(frame_interval_ms));
    try std.testing.expectEqual(@as(usize, 0), frameForMs(frame_interval_ms * spinner_frames.len));
    try std.testing.expectEqualStrings(spinner_frames[0], glyphForFrame(0));
    try std.testing.expectEqualStrings(spinner_frames[3], glyphForFrame(3 + spinner_frames.len));
}

test "tui.loader: Display sanitizes ANSI/OSC/bidi sequences and truncates safely" {
    var display = Display{};
    try std.testing.expect(!display.isActive());
    try std.testing.expect(display.message() == null);

    display.set("Allowing \x1b]2;hijack\x07\x1b[31mhost.example.com\x1b[0m\u{202E}...", 2);
    try std.testing.expect(display.isActive());
    const msg = display.message().?;
    try std.testing.expectEqualStrings("Allowing host.example.com...", msg);
    try std.testing.expectEqualStrings(spinner_frames[2], display.glyph());
    try std.testing.expect(std.mem.indexOf(u8, msg, "hijack") == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, msg, 0x1b) == null);

    // Multi-byte UTF-8 truncation never splits a codepoint.
    var wide: [300]u8 = undefined;
    for (0..100) |i| @memcpy(wide[i * 3 .. (i + 1) * 3], "日");
    display.set(&wide, 0);
    const truncated = display.message().?;
    try std.testing.expect(truncated.len <= max_message_bytes);
    try std.testing.expect(std.unicode.utf8ValidateSlice(truncated));

    display.clear();
    try std.testing.expect(!display.isActive());
    try std.testing.expect(display.message() == null);
}

test "tui.loader: Progress publishes sanitized messages across threads" {
    var progress = Progress{};
    var buf: [max_message_bytes]u8 = undefined;
    try std.testing.expect(progress.snapshot(&buf) == null);

    const Worker = struct {
        fn run(p: *Progress) void {
            p.setFmt("Allowing {d}/{d}: {s}\x1b]2;evil\x07...", .{ 2, 5, "registry.npmjs.org" });
        }
    };
    const thread = try std.Thread.spawn(.{}, Worker.run, .{&progress});
    thread.join();

    var display = Display{};
    progress.syncToDisplay(&display, frame_interval_ms * 4);
    try std.testing.expect(display.isActive());
    try std.testing.expectEqualStrings("Allowing 2/5: registry.npmjs.org...", display.message().?);
    try std.testing.expectEqualStrings(spinner_frames[4], display.glyph());

    progress.clear();
    progress.syncToDisplay(&display, frame_interval_ms * 5);
    try std.testing.expect(!display.isActive());
}

test "REVIEW-BUG tui loader truncates raw bytes before sanitization and emits replacement char" {
    var display = Display{};
    var raw: [513]u8 = undefined;
    for (0..62) |i| @memcpy(raw[i * 5 ..][0..5], "\x1b[31m");
    @memset(raw[310..511], 'a');
    raw[511] = 0xC3;
    raw[512] = 0xA9;
    display.set(&raw, 0);
    const msg = display.message().?;
    try std.testing.expect(std.mem.indexOf(u8, msg, "\u{FFFD}") == null);
}
