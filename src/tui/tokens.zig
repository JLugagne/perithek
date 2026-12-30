const std = @import("std");
const vaxis = @import("vaxis");

/// 24-bit truecolor RGB token from docs/ui-specs/layout-and-tokens.md §4.
pub const Rgb = struct {
    r: u8,
    g: u8,
    b: u8,

    /// Build an RGB token from a 0xRRGGBB literal.
    pub fn fromHex(hex: u24) Rgb {
        return .{
            .r = @intCast((hex >> 16) & 0xff),
            .g = @intCast((hex >> 8) & 0xff),
            .b = @intCast(hex & 0xff),
        };
    }

    /// Convert to a libvaxis truecolor value.
    pub fn toVaxis(self: Rgb) vaxis.Color {
        return .{ .rgb = .{ self.r, self.g, self.b } };
    }

    /// Exact channel equality.
    pub fn eql(self: Rgb, other: Rgb) bool {
        return self.r == other.r and self.g == other.g and self.b == other.b;
    }
};

/// AGENT badge foreground (`#08121f`).
pub const agent_badge_fg = Rgb.fromHex(0x08121f);
/// AGENT badge background (`#38bdf8`).
pub const agent_badge_bg = Rgb.fromHex(0x38bdf8);
/// VM badge foreground (`#19082b`).
pub const vm_badge_fg = Rgb.fromHex(0x19082b);
/// VM badge background (`#c084fc`).
pub const vm_badge_bg = Rgb.fromHex(0xc084fc);
/// MENU badge foreground (`#1f1603`).
pub const menu_badge_fg = Rgb.fromHex(0x1f1603);
/// MENU badge background (`#facc15`).
pub const menu_badge_bg = Rgb.fromHex(0xfacc15);
/// MENU accent / top border (`#facc15`).
pub const menu_border_color = menu_badge_bg;
/// MENU dock background (`#191d2b`).
pub const menu_bg_color = Rgb.fromHex(0x191d2b);
/// DIALOG badge foreground (`#062127`).
pub const dialog_badge_fg = Rgb.fromHex(0x062127);
/// DIALOG badge background (`#22d3ee`).
pub const dialog_badge_bg = Rgb.fromHex(0x22d3ee);
/// Standard modal dialog border (`#22d3ee`).
pub const dialog_border_color = dialog_badge_bg;
/// Standard modal dialog background (`#151925`).
pub const dialog_bg_color = Rgb.fromHex(0x151925);
/// Approvals / warning accent (`#fbbf24`).
pub const warning_color = Rgb.fromHex(0xfbbf24);
/// Approvals / warning badge background (rgba(251,191,36,0.16) over bar base).
pub const warning_bg = Rgb.fromHex(0x3e392c);
/// Blocked / destructive / offline accent (`#f87171`).
pub const danger_color = Rgb.fromHex(0xf87171);
/// Blocked / destructive / offline badge background (rgba(248,113,113,0.20) over bar base).
pub const danger_bg = Rgb.fromHex(0x462f3b);
/// Success / allowed / RW accent (`#4ade80`).
pub const success_color = Rgb.fromHex(0x4ade80);
/// Success badge background (rgba(74,222,128,0.18) over bar base).
pub const success_bg = Rgb.fromHex(0x23413d);
/// Primary text (`#e4e8f5`).
pub const text_primary = Rgb.fromHex(0xe4e8f5);
/// Secondary text (`#8892b0`).
pub const text_secondary = Rgb.fromHex(0x8892b0);
/// Status bar / terminal base background (`#1a1f2e`).
pub const bar_bg = Rgb.fromHex(0x1a1f2e);

test "tokens match layout-and-tokens.md §4 truecolor palette" {
    try std.testing.expectEqual(Rgb{ .r = 0x08, .g = 0x12, .b = 0x1f }, agent_badge_fg);
    try std.testing.expectEqual(Rgb{ .r = 0x38, .g = 0xbd, .b = 0xf8 }, agent_badge_bg);
    try std.testing.expectEqual(Rgb{ .r = 0x19, .g = 0x08, .b = 0x2b }, vm_badge_fg);
    try std.testing.expectEqual(Rgb{ .r = 0xc0, .g = 0x84, .b = 0xfc }, vm_badge_bg);
    try std.testing.expectEqual(Rgb{ .r = 0x1f, .g = 0x16, .b = 0x03 }, menu_badge_fg);
    try std.testing.expectEqual(Rgb{ .r = 0xfa, .g = 0xcc, .b = 0x15 }, menu_badge_bg);
    try std.testing.expectEqual(Rgb{ .r = 0x19, .g = 0x1d, .b = 0x2b }, menu_bg_color);
    try std.testing.expectEqual(Rgb{ .r = 0x06, .g = 0x21, .b = 0x27 }, dialog_badge_fg);
    try std.testing.expectEqual(Rgb{ .r = 0x22, .g = 0xd3, .b = 0xee }, dialog_badge_bg);
    try std.testing.expectEqual(Rgb{ .r = 0x15, .g = 0x19, .b = 0x25 }, dialog_bg_color);
    try std.testing.expectEqual(Rgb{ .r = 0xfb, .g = 0xbf, .b = 0x24 }, warning_color);
    try std.testing.expectEqual(Rgb{ .r = 0xf8, .g = 0x71, .b = 0x71 }, danger_color);
    try std.testing.expectEqual(Rgb{ .r = 0x4a, .g = 0xde, .b = 0x80 }, success_color);
    try std.testing.expectEqual(Rgb{ .r = 0xe4, .g = 0xe8, .b = 0xf5 }, text_primary);
    try std.testing.expectEqual(Rgb{ .r = 0x88, .g = 0x92, .b = 0xb0 }, text_secondary);
    try std.testing.expectEqual(Rgb{ .r = 0x1a, .g = 0x1f, .b = 0x2e }, bar_bg);
    try std.testing.expect(agent_badge_bg.eql(Rgb.fromHex(0x38bdf8)));
    try std.testing.expect(!agent_badge_bg.eql(vm_badge_bg));
    try std.testing.expectEqual(vaxis.Color{ .rgb = .{ 0x38, 0xbd, 0xf8 } }, agent_badge_bg.toVaxis());
}
