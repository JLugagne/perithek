const std = @import("std");

/// Log a non-fatal error without including untrusted values or secrets.
pub fn warn(comptime context: []const u8, err: anyerror) void {
    std.log.warn("{s}: {s}", .{ context, @errorName(err) });
}

/// Log a non-fatal cleanup failure at debug level.
pub fn debug(comptime context: []const u8, err: anyerror) void {
    std.log.debug("{s}: {s}", .{ context, @errorName(err) });
}
