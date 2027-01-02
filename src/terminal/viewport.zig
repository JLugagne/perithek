const std = @import("std");
const ghostty = @import("ghostty-vt");
const vaxis = @import("vaxis");
const security = @import("security");
const config = @import("config");
const vt = @import("vt.zig");
const splash = @import("splash.zig");

pub const Error = vt.Error;

pub const min_cols: u16 = 10;
pub const min_rows: u16 = 2;
pub const notice_text = "Terminal too small (min 10x2)";

pub const Layout = struct {
    host_cols: u16,
    host_rows: u16,
    cols: u16,
    rows: u16,
    paused: bool,

    pub fn statusRow(self: Layout) u16 {
        return if (self.host_rows == 0) 0 else self.host_rows - 1;
    }
};

/// @implements(TRM-RND-001.I1#0ad05101)
pub fn computeLayout(host_cols: u16, host_rows: u16) Layout {
    const paused = host_cols < min_cols or host_rows < min_rows;
    return .{
        .host_cols = host_cols,
        .host_rows = host_rows,
        .cols = host_cols,
        .rows = if (host_rows > 1) host_rows - 1 else 0,
        .paused = paused,
    };
}

/// Configured docked split edge (`CFG-HST-001`).
pub const SplitPosition = config.SplitPosition;
/// Focused pane used to highlight the split divider/header (`TRM-RND-001.I1`).
pub const SplitFocus = enum { agent, split };

pub const min_split_pane_rows: u16 = 4;
pub const min_split_pane_cols: u16 = 16;

pub const PaneRect = struct {
    x: u16 = 0,
    y: u16 = 0,
    width: u16 = 0,
    height: u16 = 0,
};

pub const SplitDivider = struct {
    x: u16 = 0,
    y: u16 = 0,
    width: u16 = 0,
    height: u16 = 0,
    horizontal: bool = true,
};

/// Computed docked split geometry inside the `W x (H - 1)` viewport.
/// When `active` is false, `fallback` is true and the agent receives the full
/// single-pane viewport (`split` and `divider` are zero-size).
pub const SplitLayout = struct {
    host_cols: u16,
    host_rows: u16,
    viewport_cols: u16,
    viewport_rows: u16,
    position: SplitPosition,
    size_percent: u8,
    active: bool,
    fallback: bool,
    agent: PaneRect,
    split: PaneRect,
    divider: SplitDivider,

    pub fn dividerRect(self: SplitLayout) PaneRect {
        return .{
            .x = self.divider.x,
            .y = self.divider.y,
            .width = self.divider.width,
            .height = self.divider.height,
        };
    }

    pub fn paneRect(self: SplitLayout, pane: SplitFocus) PaneRect {
        return switch (pane) {
            .agent => self.agent,
            .split => self.split,
        };
    }
};

/// Compute the docked split geometry for `bottom`/`top`/`left`/`right` and
/// `split_size_percent` (`20..70`). Falls back to single-pane agent display if
/// either pane would be below 4 rows or 16 columns.
/// @implements(TRM-RND-001.I1#0ad05101)
pub fn computeSplitLayout(
    host_cols: u16,
    host_rows: u16,
    position: SplitPosition,
    size_percent: u8,
) SplitLayout {
    const viewport_cols = host_cols;
    const viewport_rows: u16 = if (host_rows > 1) host_rows - 1 else 0;
    const clamped_percent: u8 = @max(@as(u8, 20), @min(@as(u8, 70), size_percent));
    const horizontal = position == .bottom or position == .top;

    const fallback_layout = SplitLayout{
        .host_cols = host_cols,
        .host_rows = host_rows,
        .viewport_cols = viewport_cols,
        .viewport_rows = viewport_rows,
        .position = position,
        .size_percent = clamped_percent,
        .active = false,
        .fallback = true,
        .agent = .{ .x = 0, .y = 0, .width = viewport_cols, .height = viewport_rows },
        .split = .{},
        .divider = .{ .horizontal = horizontal },
    };

    if (host_cols < min_cols or host_rows < min_rows or viewport_cols == 0 or viewport_rows == 0) {
        return fallback_layout;
    }

    if (horizontal) {
        const split_h: u16 = @intCast((@as(u32, viewport_rows) * clamped_percent) / 100);
        const agent_h: u16 = if (viewport_rows > split_h + 1) viewport_rows - split_h - 1 else 0;
        if (viewport_cols < min_split_pane_cols or split_h < min_split_pane_rows or agent_h < min_split_pane_rows) {
            return fallback_layout;
        }
        if (position == .bottom) {
            return .{
                .host_cols = host_cols,
                .host_rows = host_rows,
                .viewport_cols = viewport_cols,
                .viewport_rows = viewport_rows,
                .position = position,
                .size_percent = clamped_percent,
                .active = true,
                .fallback = false,
                .agent = .{ .x = 0, .y = 0, .width = viewport_cols, .height = agent_h },
                .split = .{ .x = 0, .y = agent_h + 1, .width = viewport_cols, .height = split_h },
                .divider = .{ .x = 0, .y = agent_h, .width = viewport_cols, .height = 1, .horizontal = true },
            };
        }
        return .{
            .host_cols = host_cols,
            .host_rows = host_rows,
            .viewport_cols = viewport_cols,
            .viewport_rows = viewport_rows,
            .position = position,
            .size_percent = clamped_percent,
            .active = true,
            .fallback = false,
            .split = .{ .x = 0, .y = 0, .width = viewport_cols, .height = split_h },
            .divider = .{ .x = 0, .y = split_h, .width = viewport_cols, .height = 1, .horizontal = true },
            .agent = .{ .x = 0, .y = split_h + 1, .width = viewport_cols, .height = agent_h },
        };
    }

    const split_w: u16 = @intCast((@as(u32, viewport_cols) * clamped_percent) / 100);
    const agent_w: u16 = if (viewport_cols > split_w + 1) viewport_cols - split_w - 1 else 0;
    if (viewport_rows < min_split_pane_rows or split_w < min_split_pane_cols or agent_w < min_split_pane_cols) {
        return fallback_layout;
    }
    if (position == .left) {
        return .{
            .host_cols = host_cols,
            .host_rows = host_rows,
            .viewport_cols = viewport_cols,
            .viewport_rows = viewport_rows,
            .position = position,
            .size_percent = clamped_percent,
            .active = true,
            .fallback = false,
            .split = .{ .x = 0, .y = 0, .width = split_w, .height = viewport_rows },
            .divider = .{ .x = split_w, .y = 0, .width = 1, .height = viewport_rows, .horizontal = false },
            .agent = .{ .x = split_w + 1, .y = 0, .width = agent_w, .height = viewport_rows },
        };
    }
    return .{
        .host_cols = host_cols,
        .host_rows = host_rows,
        .viewport_cols = viewport_cols,
        .viewport_rows = viewport_rows,
        .position = position,
        .size_percent = clamped_percent,
        .active = true,
        .fallback = false,
        .agent = .{ .x = 0, .y = 0, .width = agent_w, .height = viewport_rows },
        .divider = .{ .x = agent_w, .y = 0, .width = 1, .height = viewport_rows, .horizontal = false },
        .split = .{ .x = agent_w + 1, .y = 0, .width = split_w, .height = viewport_rows },
    };
}

fn eventInRect(rect: PaneRect, event: vt.MouseEvent) bool {
    if (event.col < rect.x or event.row < rect.y) return false;
    return event.col - rect.x < rect.width and event.row - rect.y < rect.height;
}

fn translateEventForRect(rect: PaneRect, event: vt.MouseEvent) vt.MouseEvent {
    var translated = event;
    translated.col = event.col - rect.x;
    translated.row = event.row - rect.y;
    return translated;
}

pub const SplitHit = struct {
    pane: SplitFocus,
    event: vt.MouseEvent,
};

/// Pane hit-testing and inner-coordinate translation for the docked split
/// layout, rejecting the divider row/column and status bar.
/// @implements(TRM-RND-001.I4#d56173be)
pub fn hitTestSplitLayout(layout: SplitLayout, event: vt.MouseEvent) ?SplitHit {
    if (eventInRect(layout.agent, event)) {
        return .{ .pane = .agent, .event = translateEventForRect(layout.agent, event) };
    }
    if (layout.active and eventInRect(layout.split, event)) {
        return .{ .pane = .split, .event = translateEventForRect(layout.split, event) };
    }
    return null;
}

/// Convenience hit-test computing the split layout from host dimensions.
pub fn hitTestSplit(
    host_cols: u16,
    host_rows: u16,
    position: SplitPosition,
    size_percent: u8,
    event: vt.MouseEvent,
) ?SplitHit {
    return hitTestSplitLayout(computeSplitLayout(host_cols, host_rows, position, size_percent), event);
}

/// Translate a host-cell mouse event into the docked split pane's inner
/// coordinates, returning null outside the split pane (including divider,
/// agent pane, status bar, and single-pane fallback).
/// @implements(TRM-RND-001.I4#d56173be)
pub fn translateSplitMouse(
    host_cols: u16,
    host_rows: u16,
    position: SplitPosition,
    size_percent: u8,
    event: vt.MouseEvent,
) ?vt.MouseEvent {
    const hit = hitTestSplit(host_cols, host_rows, position, size_percent, event) orelse return null;
    if (hit.pane != .split) return null;
    return hit.event;
}

/// Translate a host-cell mouse event into the agent pane's inner coordinates
/// when the docked split is visible; null when the click is in the split pane,
/// divider, or status bar.
/// @implements(TRM-RND-001.I4#d56173be)
pub fn translateSplitAgentMouse(
    host_cols: u16,
    host_rows: u16,
    position: SplitPosition,
    size_percent: u8,
    event: vt.MouseEvent,
) ?vt.MouseEvent {
    const hit = hitTestSplit(host_cols, host_rows, position, size_percent, event) orelse return null;
    if (hit.pane != .agent) return null;
    return hit.event;
}

/// Centered floating VM console geometry within the host viewport rows
/// `0 .. H - 2`, including the bordered window and its inner PTY content rect.
pub const FloatingVmRect = struct {
    outer_x: u16,
    outer_y: u16,
    outer_w: u16,
    outer_h: u16,
    inner_x: u16,
    inner_y: u16,
    inner_w: u16,
    inner_h: u16,
    bordered: bool,
};

/// Compute the floating VM window rect from host dimensions. Uses centered
/// margins when `host_cols >= 24` and `host_rows >= 10`, otherwise the full
/// `W x (H - 1)` viewport fallback.
/// @implements(TRM-RND-001.I1#0ad05101)
pub fn floatingVmRect(host_cols: u16, host_rows: u16) FloatingVmRect {
    const viewport_h: u16 = if (host_rows > 1) host_rows - 1 else 0;
    if (host_cols >= 24 and host_rows >= 10) {
        const margin_x = @max(@as(u16, 2), host_cols / 12);
        const margin_y = @max(@as(u16, 1), viewport_h / 10);
        const outer_w = host_cols - 2 * margin_x;
        const outer_h = viewport_h - 2 * margin_y;
        return .{
            .outer_x = margin_x,
            .outer_y = margin_y,
            .outer_w = outer_w,
            .outer_h = outer_h,
            .inner_x = margin_x + 1,
            .inner_y = margin_y + 1,
            .inner_w = outer_w - 2,
            .inner_h = outer_h - 2,
            .bordered = true,
        };
    }
    return .{
        .outer_x = 0,
        .outer_y = 0,
        .outer_w = host_cols,
        .outer_h = viewport_h,
        .inner_x = 0,
        .inner_y = 0,
        .inner_w = host_cols,
        .inner_h = viewport_h,
        .bordered = false,
    };
}

/// Translate a host-cell mouse event into the floating VM PTY's inner
/// coordinates. Returns `null` for outer margins, the border, or the status
/// bar row.
/// @implements(TRM-RND-001.I4#d56173be)
pub fn translateVmMouse(host_cols: u16, host_rows: u16, event: vt.MouseEvent) ?vt.MouseEvent {
    const rect = floatingVmRect(host_cols, host_rows);
    if (event.col < rect.inner_x or event.row < rect.inner_y) return null;
    const col = event.col - rect.inner_x;
    const row = event.row - rect.inner_y;
    if (col >= rect.inner_w or row >= rect.inner_h) return null;
    var translated = event;
    translated.col = col;
    translated.row = row;
    return translated;
}

const VmFrameStyles = struct {
    border: vaxis.Style,
    header: vaxis.Style,
    hint: vaxis.Style,
};

fn currentVmStyles() VmFrameStyles {
    const palette = config.config.activePalette();
    const border_color = vaxis.Color{ .rgb = palette.border_vm };
    const panel_bg = vaxis.Color{ .rgb = palette.surface_base };
    const hint_color = vaxis.Color{ .rgb = palette.text_secondary };
    return .{
        .border = .{ .fg = border_color, .bg = panel_bg },
        .header = .{ .fg = border_color, .bg = panel_bg, .bold = true },
        .hint = .{ .fg = hint_color, .bg = panel_bg },
    };
}

fn displayWidth(text: []const u8) u16 {
    var total: usize = 0;
    var it = vaxis.unicode.graphemeIterator(text);
    while (it.next()) |g| {
        const bytes = text[g.start .. g.start + g.len];
        total += vaxis.gwidth.gwidth(bytes, .unicode);
    }
    return @intCast(@min(total, std.math.maxInt(u16)));
}

fn writeClippedText(
    win: vaxis.Window,
    arena: std.mem.Allocator,
    col_in: u16,
    row: u16,
    text: []const u8,
    max_cols: u16,
    style: vaxis.Style,
) Error!u16 {
    if (max_cols == 0 or row >= win.height or col_in >= win.width) return 0;
    const limit = @min(max_cols, win.width - col_in);
    var it = vaxis.unicode.graphemeIterator(text);
    var col = col_in;
    var written: u16 = 0;
    while (it.next()) |g| {
        const bytes = text[g.start .. g.start + g.len];
        const w_raw: usize = vaxis.gwidth.gwidth(bytes, .unicode);
        if (w_raw == 0 or w_raw > 2) continue;
        const w: u16 = @intCast(w_raw);
        if (w > limit - written) break;
        const copy = arena.dupe(u8, bytes) catch return error.OutOfMemory;
        win.writeCell(col, row, .{
            .char = .{ .grapheme = copy, .width = @intCast(w) },
            .style = style,
        });
        col += w;
        written += w;
    }
    return written;
}

const ScreenDims = struct { cols: u16, rows: u16 };

fn screenDims(layout: Layout) ?ScreenDims {
    if (layout.host_cols == 0 or layout.host_rows == 0) return null;
    if (layout.paused) return .{ .cols = layout.host_cols, .rows = 1 };
    return .{ .cols = layout.cols, .rows = layout.rows };
}

const ascii_table: [95][1]u8 = blk: {
    var result: [95][1]u8 = undefined;
    for (0..95) |i| result[i][0] = @intCast(32 + i);
    break :blk result;
};

/// Headless libvaxis viewport sized W x (H - 1), reserving row H - 1 for the
/// status bar and guarding minimum host dimensions.
/// @implements(TRM-RND-001#e5595f0b)
/// @implements(TRM-RND-001.I1#0ad05101)
/// @implements(TRM-RND-001.I3#f7d7f045)
/// @implements(TRM-RND-001.E1#cd2d4787)
pub const Viewport = struct {
    allocator: std.mem.Allocator,
    layout: Layout,
    screen: ?vaxis.Screen = null,
    arena: std.heap.ArenaAllocator,
    frames_drawn: usize = 0,
    frames_deferred: usize = 0,
    paused_draws: usize = 0,

    pub fn init(allocator: std.mem.Allocator, host_cols: u16, host_rows: u16) Error!Viewport {
        var self = Viewport{
            .allocator = allocator,
            .layout = computeLayout(host_cols, host_rows),
            .arena = std.heap.ArenaAllocator.init(allocator),
        };
        errdefer self.deinit();
        try self.rebuildScreen();
        return self;
    }

    pub fn deinit(self: *Viewport) void {
        if (self.screen) |*screen| screen.deinit(self.allocator);
        self.screen = null;
        self.arena.deinit();
        self.* = undefined;
    }

    pub fn resize(self: *Viewport, host_cols: u16, host_rows: u16) Error!void {
        const previous = self.layout;
        self.layout = computeLayout(host_cols, host_rows);
        errdefer self.layout = previous;
        try self.rebuildScreen();
    }

    pub fn paused(self: *const Viewport) bool {
        return self.layout.paused;
    }

    pub fn statusRow(self: *const Viewport) u16 {
        return self.layout.statusRow();
    }

    pub fn screenSize(self: *const Viewport) struct { cols: u16, rows: u16 } {
        if (self.screen) |screen| return .{ .cols = screen.width, .rows = screen.height };
        return .{ .cols = 0, .rows = 0 };
    }

    pub fn window(self: *Viewport) ?vaxis.Window {
        if (self.screen) |*screen| return screenWindow(screen);
        return null;
    }

    /// Draw the active PTY frame through libvaxis, honoring minimum size,
    /// synchronized output hold, truecolor, attributes and cursor state.
    /// @implements(TRM-RND-001.I3#f7d7f045)
    /// @implements(TRM-RND-001.I5#14897ac3)
    pub fn draw(self: *Viewport, state: *vt.VtState) Error!void {
        const screen = if (self.screen) |*s| s else return;
        const win = screenWindow(screen);
        if (self.layout.paused) {
            self.drawNotice(win);
            self.paused_draws += 1;
            return;
        }
        state.lock();
        defer state.unlock();
        if (state.synchronizedOutputHeldLocked()) {
            self.frames_deferred += 1;
            return;
        }
        try state.updateRenderLocked();
        try self.drawRenderState(win, state.renderStateLocked(), true, true);
        self.frames_drawn += 1;
    }

    /// Draw into a caller-owned viewport window (for embedding in the host
    /// Vaxis screen) without touching this viewport's internal screen.
    pub fn drawIntoWindow(self: *Viewport, win: vaxis.Window, state: *vt.VtState) Error!void {
        if (self.layout.paused) {
            self.drawNotice(win);
            return;
        }
        state.lock();
        defer state.unlock();
        if (state.synchronizedOutputHeldLocked()) {
            self.frames_deferred += 1;
            try self.drawRenderState(win, state.renderStateLocked(), true, true);
            return;
        }
        try state.updateRenderLocked();
        try self.drawRenderState(win, state.renderStateLocked(), true, true);
    }

    /// Render the agent PTY as the background viewport and overlay the VM
    /// console PTY inside the floating VM window (or full-viewport fallback).
    /// @implements(TRM-RND-001.I1#0ad05101)
    /// @implements(TRM-RND-001.I4#d56173be)
    /// @implements(SEC-DSP-001.I1#537d2660)
    pub fn drawFloatingVmFrame(
        self: *Viewport,
        win: vaxis.Window,
        agent_vt: ?*vt.VtState,
        vm_vt: *vt.VtState,
        sandbox_name: []const u8,
        guest_shortcut_label: []const u8,
    ) Error!void {
        return self.drawFloatingVmFrameWithSplash(win, agent_vt, vm_vt, sandbox_name, guest_shortcut_label, null);
    }

    /// Render the floating VM frame; when `vm_splash` is non-null, draw the
    /// centered VM startup splash inside the inner VM subwindow with the
    /// cursor hidden instead of live `vm_vt` content.
    /// @implements(TRM-RND-001.I7#45d2e166)
    /// @implements(TRM-RND-001.I1#0ad05101)
    /// @implements(TRM-RND-001.I4#d56173be)
    /// @implements(SEC-DSP-001.I1#537d2660)
    pub fn drawFloatingVmFrameWithSplash(
        self: *Viewport,
        win: vaxis.Window,
        agent_vt: ?*vt.VtState,
        vm_vt: ?*vt.VtState,
        sandbox_name: []const u8,
        guest_shortcut_label: []const u8,
        vm_splash: ?*splash.SplashRenderer,
    ) Error!void {
        return self.drawComposedFrame(win, .{
            .agent_vt = agent_vt,
            .with_floating_vm = true,
            .floating_vm_vt = vm_vt,
            .sandbox_name = sandbox_name,
            .guest_shortcut_label = guest_shortcut_label,
            .floating_vm_splash = vm_splash,
        });
    }

    /// Render the agent and docked split console panes separated by the
    /// 1-cell themed divider/header highlighting the focused pane.
    /// @implements(TRM-RND-001.I1#0ad05101)
    /// @implements(TRM-RND-001.I4#d56173be)
    /// @implements(SEC-DSP-001.I1#537d2660)
    pub fn drawSplitFrame(
        self: *Viewport,
        win: vaxis.Window,
        agent_vt: ?*vt.VtState,
        split_vt: ?*vt.VtState,
        position: SplitPosition,
        size_percent: u8,
        focus: SplitFocus,
        sandbox_name: []const u8,
    ) Error!void {
        return self.drawSplitFrameWithSplash(
            win,
            agent_vt,
            split_vt,
            position,
            size_percent,
            focus,
            sandbox_name,
            null,
            null,
        );
    }

    /// Named-agent variant of `drawSplitFrame` used by the live TUI so the
    /// agent splash status line carries the resolved agent name.
    pub fn drawSplitFrameForAgent(
        self: *Viewport,
        win: vaxis.Window,
        agent_vt: ?*vt.VtState,
        split_vt: ?*vt.VtState,
        position: SplitPosition,
        size_percent: u8,
        focus: SplitFocus,
        agent_name: []const u8,
        sandbox_name: []const u8,
    ) Error!void {
        return self.drawSplitFrameWithSplashForAgent(
            win,
            agent_vt,
            split_vt,
            position,
            size_percent,
            focus,
            agent_name,
            sandbox_name,
            null,
            null,
        );
    }

    /// Render the agent + docked split frame with optional startup splashes
    /// inside each pane, resetting the shared frame arena exactly once.
    /// @implements(TRM-RND-001.I1#0ad05101)
    /// @implements(TRM-RND-001.I7#45d2e166)
    /// @implements(TRM-RND-001.I4#d56173be)
    /// @implements(SEC-DSP-001.I1#537d2660)
    pub fn drawSplitFrameWithSplash(
        self: *Viewport,
        win: vaxis.Window,
        agent_vt: ?*vt.VtState,
        split_vt: ?*vt.VtState,
        position: SplitPosition,
        size_percent: u8,
        focus: SplitFocus,
        sandbox_name: []const u8,
        agent_splash: ?*splash.SplashRenderer,
        split_splash: ?*splash.SplashRenderer,
    ) Error!void {
        return self.drawSplitFrameWithSplashForAgent(
            win,
            agent_vt,
            split_vt,
            position,
            size_percent,
            focus,
            "claude",
            sandbox_name,
            agent_splash,
            split_splash,
        );
    }

    /// Named-agent variant of `drawSplitFrameWithSplash`.
    pub fn drawSplitFrameWithSplashForAgent(
        self: *Viewport,
        win: vaxis.Window,
        agent_vt: ?*vt.VtState,
        split_vt: ?*vt.VtState,
        position: SplitPosition,
        size_percent: u8,
        focus: SplitFocus,
        agent_name: []const u8,
        sandbox_name: []const u8,
        agent_splash: ?*splash.SplashRenderer,
        split_splash: ?*splash.SplashRenderer,
    ) Error!void {
        return self.drawComposedFrame(win, .{
            .agent_vt = agent_vt,
            .split_vt = split_vt,
            .show_split = true,
            .position = position,
            .size_percent = size_percent,
            .focus = focus,
            .agent_name = agent_name,
            .sandbox_name = sandbox_name,
            .agent_splash = agent_splash,
            .split_splash = split_splash,
        });
    }

    /// Compose agent + docked split + floating VM layers into one frame with
    /// one arena reset, preserving the floating VM overlay behavior on top of
    /// either the single agent viewport or the split panes.
    /// @implements(TRM-RND-001.I1#0ad05101)
    /// @implements(TRM-RND-001.I7#45d2e166)
    /// @implements(TRM-RND-001.I4#d56173be)
    /// @implements(SEC-DSP-001.I1#537d2660)
    pub fn drawSplitWithFloatingVmFrameWithSplash(
        self: *Viewport,
        win: vaxis.Window,
        agent_vt: ?*vt.VtState,
        split_vt: ?*vt.VtState,
        vm_vt: ?*vt.VtState,
        position: SplitPosition,
        size_percent: u8,
        focus: SplitFocus,
        sandbox_name: []const u8,
        guest_shortcut_label: []const u8,
        agent_splash: ?*splash.SplashRenderer,
        split_splash: ?*splash.SplashRenderer,
        vm_splash: ?*splash.SplashRenderer,
    ) Error!void {
        return self.drawSplitWithFloatingVmFrameWithSplashForAgent(
            win,
            agent_vt,
            split_vt,
            vm_vt,
            position,
            size_percent,
            focus,
            "claude",
            sandbox_name,
            guest_shortcut_label,
            agent_splash,
            split_splash,
            vm_splash,
        );
    }

    /// Named-agent variant of `drawSplitWithFloatingVmFrameWithSplash`.
    pub fn drawSplitWithFloatingVmFrameWithSplashForAgent(
        self: *Viewport,
        win: vaxis.Window,
        agent_vt: ?*vt.VtState,
        split_vt: ?*vt.VtState,
        vm_vt: ?*vt.VtState,
        position: SplitPosition,
        size_percent: u8,
        focus: SplitFocus,
        agent_name: []const u8,
        sandbox_name: []const u8,
        guest_shortcut_label: []const u8,
        agent_splash: ?*splash.SplashRenderer,
        split_splash: ?*splash.SplashRenderer,
        vm_splash: ?*splash.SplashRenderer,
    ) Error!void {
        return self.drawComposedFrame(win, .{
            .agent_vt = agent_vt,
            .split_vt = split_vt,
            .show_split = true,
            .position = position,
            .size_percent = size_percent,
            .focus = focus,
            .agent_name = agent_name,
            .with_floating_vm = true,
            .floating_vm_vt = vm_vt,
            .sandbox_name = sandbox_name,
            .guest_shortcut_label = guest_shortcut_label,
            .agent_splash = agent_splash,
            .split_splash = split_splash,
            .floating_vm_splash = vm_splash,
        });
    }

    const ComposeOptions = struct {
        agent_vt: ?*vt.VtState = null,
        split_vt: ?*vt.VtState = null,
        show_split: bool = false,
        position: SplitPosition = .bottom,
        size_percent: u8 = 35,
        focus: SplitFocus = .agent,
        agent_name: []const u8 = "claude",
        with_floating_vm: bool = false,
        floating_vm_vt: ?*vt.VtState = null,
        sandbox_name: []const u8,
        guest_shortcut_label: []const u8 = "Alt+I",
        agent_splash: ?*splash.SplashRenderer = null,
        split_splash: ?*splash.SplashRenderer = null,
        floating_vm_splash: ?*splash.SplashRenderer = null,
    };

    const SplashKind = enum { agent, vm, split };

    const SplashTracker = struct {
        used: [3]?*splash.SplashRenderer = .{ null, null, null },
        count: usize = 0,

        fn seenBefore(self: *SplashTracker, renderer: *splash.SplashRenderer) bool {
            for (self.used[0..self.count]) |item| {
                if (item == renderer) return true;
            }
            if (self.count < self.used.len) {
                self.used[self.count] = renderer;
                self.count += 1;
            }
            return false;
        }
    };

    fn drawComposedFrame(self: *Viewport, win: vaxis.Window, options: ComposeOptions) Error!void {
        if (self.layout.paused) {
            self.drawNotice(win);
            return;
        }
        // Reset the shared frame arena exactly once per composed frame; every
        // pane's grapheme slices stay valid until vx.render().
        _ = self.arena.reset(.retain_capacity);
        const viewport_w = @min(win.width, self.layout.host_cols);
        const viewport_h = @min(win.height, self.layout.rows);
        const viewport_win = win.child(.{
            .x_off = 0,
            .y_off = 0,
            .width = viewport_w,
            .height = viewport_h,
        });
        viewport_win.hideCursor();
        var tracker = SplashTracker{};

        if (options.show_split) {
            const split_layout = computeSplitLayout(
                self.layout.host_cols,
                self.layout.host_rows,
                options.position,
                options.size_percent,
            );
            if (split_layout.active) {
                const agent_win = viewport_win.child(.{
                    .x_off = split_layout.agent.x,
                    .y_off = split_layout.agent.y,
                    .width = split_layout.agent.width,
                    .height = split_layout.agent.height,
                });
                const split_win = viewport_win.child(.{
                    .x_off = split_layout.split.x,
                    .y_off = split_layout.split.y,
                    .width = split_layout.split.width,
                    .height = split_layout.split.height,
                });
                // Draw unfocused pane first so the focused pane's cursor
                // visibility and shape (or splash hideCursor) always wins.
                if (options.focus == .agent) {
                    try self.drawPane(
                        split_win,
                        options.split_vt,
                        options.split_splash,
                        .split,
                        options.agent_name,
                        options.sandbox_name,
                        false,
                        &tracker,
                    );
                    try self.drawPane(
                        agent_win,
                        options.agent_vt,
                        options.agent_splash,
                        .agent,
                        options.agent_name,
                        options.sandbox_name,
                        !options.with_floating_vm,
                        &tracker,
                    );
                } else {
                    try self.drawPane(
                        agent_win,
                        options.agent_vt,
                        options.agent_splash,
                        .agent,
                        options.agent_name,
                        options.sandbox_name,
                        false,
                        &tracker,
                    );
                    try self.drawPane(
                        split_win,
                        options.split_vt,
                        options.split_splash,
                        .split,
                        options.agent_name,
                        options.sandbox_name,
                        !options.with_floating_vm,
                        &tracker,
                    );
                }
                try self.drawSplitDivider(viewport_win, split_layout, options.focus);
            } else {
                // Clean single-pane fallback when either pane would be below
                // 4 rows or 16 columns.
                try self.drawPane(
                    viewport_win,
                    options.agent_vt,
                    options.agent_splash,
                    .agent,
                    options.agent_name,
                    options.sandbox_name,
                    !options.with_floating_vm,
                    &tracker,
                );
            }
        } else {
            try self.drawPane(
                viewport_win,
                options.agent_vt,
                null,
                .agent,
                options.agent_name,
                options.sandbox_name,
                !options.with_floating_vm,
                &tracker,
            );
        }

        if (options.with_floating_vm) {
            const rect = floatingVmRect(self.layout.host_cols, self.layout.host_rows);
            if (rect.bordered) {
                try self.drawFloatingBorder(viewport_win, rect, options.sandbox_name, options.guest_shortcut_label);
                const inner_win = viewport_win.child(.{
                    .x_off = @intCast(rect.inner_x),
                    .y_off = @intCast(rect.inner_y),
                    .width = rect.inner_w,
                    .height = rect.inner_h,
                });
                try self.drawPane(
                    inner_win,
                    options.floating_vm_vt,
                    options.floating_vm_splash,
                    .vm,
                    options.agent_name,
                    options.sandbox_name,
                    true,
                    &tracker,
                );
            } else {
                const full_win = viewport_win.child(.{
                    .x_off = 0,
                    .y_off = 0,
                    .width = @min(viewport_win.width, rect.inner_w),
                    .height = @min(viewport_win.height, rect.inner_h),
                });
                try self.drawPane(
                    full_win,
                    options.floating_vm_vt,
                    options.floating_vm_splash,
                    .vm,
                    options.agent_name,
                    options.sandbox_name,
                    true,
                    &tracker,
                );
            }
        }
    }

    fn drawPane(
        self: *Viewport,
        pane_win: vaxis.Window,
        state: ?*vt.VtState,
        splash_renderer: ?*splash.SplashRenderer,
        splash_kind: SplashKind,
        agent_name: []const u8,
        sandbox_name: []const u8,
        show_cursor: bool,
        tracker: *SplashTracker,
    ) Error!void {
        if (splash_renderer) |renderer| {
            const seen = tracker.seenBefore(renderer);
            switch (splash_kind) {
                .agent => {
                    if (seen) {
                        try renderer.drawNoReset(pane_win, agent_name, sandbox_name);
                    } else {
                        try renderer.draw(pane_win, agent_name, sandbox_name);
                    }
                },
                .vm => {
                    if (seen) {
                        try renderer.drawVmNoReset(pane_win, sandbox_name);
                    } else {
                        try renderer.drawVm(pane_win, sandbox_name);
                    }
                },
                .split => {
                    if (seen) {
                        try renderer.drawSplitNoReset(pane_win, sandbox_name);
                    } else {
                        try renderer.drawSplit(pane_win, sandbox_name);
                    }
                },
            }
            return;
        }
        pane_win.clear();
        if (show_cursor) pane_win.hideCursor();
        if (state) |vt_state| {
            try self.renderStateIntoWindow(pane_win, vt_state, false, show_cursor);
        }
    }

    fn drawSplitDivider(
        self: *Viewport,
        win: vaxis.Window,
        layout: SplitLayout,
        focus: SplitFocus,
    ) Error!void {
        const palette = config.config.activePalette();
        const accent_rgb = if (focus == .agent) palette.border_dialog else palette.border_vm;
        const accent = vaxis.Color{ .rgb = accent_rgb };
        const base_bg = vaxis.Color{ .rgb = palette.surface_base };
        const line_style = vaxis.Style{ .fg = accent, .bg = base_bg, .bold = true };
        const active_label_style = vaxis.Style{
            .fg = accent,
            .bg = vaxis.Color{ .rgb = palette.surface_selection },
            .bold = true,
        };
        const inactive_label_style = vaxis.Style{
            .fg = vaxis.Color{ .rgb = palette.text_secondary },
            .bg = base_bg,
        };
        const divider = layout.divider;
        const arena_alloc = self.arena.allocator();
        if (divider.horizontal) {
            var x: u16 = divider.x;
            while (x < divider.x + divider.width and x < win.width) : (x += 1) {
                win.writeCell(x, divider.y, .{
                    .char = .{ .grapheme = "\u{2500}", .width = 1 },
                    .style = line_style,
                });
            }
            const agent_label = "[ AGENT ]";
            const split_label = "[ SPLIT ]";
            const agent_label_len: u16 = @intCast(agent_label.len);
            const split_label_len: u16 = @intCast(split_label.len);
            const total_labels = agent_label_len + split_label_len + 4;
            if (divider.width >= total_labels) {
                _ = try writeClippedText(
                    win,
                    arena_alloc,
                    divider.x + 1,
                    divider.y,
                    agent_label,
                    agent_label_len,
                    if (focus == .agent) active_label_style else inactive_label_style,
                );
                _ = try writeClippedText(
                    win,
                    arena_alloc,
                    divider.x + divider.width - 1 - split_label_len,
                    divider.y,
                    split_label,
                    split_label_len,
                    if (focus == .split) active_label_style else inactive_label_style,
                );
            } else if (divider.width > 0) {
                const focused_label = if (focus == .agent) agent_label else split_label;
                _ = try writeClippedText(
                    win,
                    arena_alloc,
                    divider.x,
                    divider.y,
                    focused_label,
                    @min(@as(u16, @intCast(focused_label.len)), divider.width),
                    active_label_style,
                );
            }
            return;
        }

        var y: u16 = divider.y;
        while (y < divider.y + divider.height and y < win.height) : (y += 1) {
            win.writeCell(divider.x, y, .{
                .char = .{ .grapheme = "\u{2502}", .width = 1 },
                .style = line_style,
            });
        }
        const focused_label = if (focus == .agent) "AGENT" else "SPLIT";
        var row: usize = 0;
        while (row < focused_label.len and row < divider.height and divider.y + row < win.height) : (row += 1) {
            win.writeCell(divider.x, divider.y + @as(u16, @intCast(row)), .{
                .char = .{ .grapheme = focused_label[row .. row + 1], .width = 1 },
                .style = active_label_style,
            });
        }
    }

    fn renderStateIntoWindow(
        self: *Viewport,
        win: vaxis.Window,
        state: *vt.VtState,
        reset_arena: bool,
        show_cursor: bool,
    ) Error!void {
        state.lock();
        defer state.unlock();
        if (reset_arena) _ = self.arena.reset(.retain_capacity);
        if (state.synchronizedOutputHeldLocked()) {
            self.frames_deferred += 1;
            try self.drawRenderState(win, state.renderStateLocked(), false, show_cursor);
            return;
        }
        try state.updateRenderLocked();
        try self.drawRenderState(win, state.renderStateLocked(), false, show_cursor);
    }

    fn drawFloatingBorder(
        self: *Viewport,
        win: vaxis.Window,
        rect: FloatingVmRect,
        sandbox_name: []const u8,
        guest_shortcut_label: []const u8,
    ) Error!void {
        if (rect.outer_w < 2 or rect.outer_h < 2) return;
        const styles = currentVmStyles();
        const x0 = rect.outer_x;
        const y0 = rect.outer_y;
        const x1 = x0 + rect.outer_w - 1;
        const y1 = y0 + rect.outer_h - 1;

        var x: u16 = x0 + 1;
        while (x < x1) : (x += 1) {
            win.writeCell(x, y0, .{
                .char = .{ .grapheme = "\u{2500}", .width = 1 },
                .style = styles.border,
            });
            win.writeCell(x, y1, .{
                .char = .{ .grapheme = "\u{2500}", .width = 1 },
                .style = styles.border,
            });
        }
        var y: u16 = y0 + 1;
        while (y < y1) : (y += 1) {
            win.writeCell(x0, y, .{
                .char = .{ .grapheme = "\u{2502}", .width = 1 },
                .style = styles.border,
            });
            win.writeCell(x1, y, .{
                .char = .{ .grapheme = "\u{2502}", .width = 1 },
                .style = styles.border,
            });
        }
        win.writeCell(x0, y0, .{ .char = .{ .grapheme = "\u{256D}", .width = 1 }, .style = styles.border });
        win.writeCell(x1, y0, .{ .char = .{ .grapheme = "\u{256E}", .width = 1 }, .style = styles.border });
        win.writeCell(x0, y1, .{ .char = .{ .grapheme = "\u{2570}", .width = 1 }, .style = styles.border });
        win.writeCell(x1, y1, .{ .char = .{ .grapheme = "\u{256F}", .width = 1 }, .style = styles.border });

        if (rect.outer_w < 6) return;
        const clean_sandbox = security.display.sanitizeUiText(self.allocator, sandbox_name) catch return error.OutOfMemory;
        defer self.allocator.free(clean_sandbox);
        const clean_hint = security.display.sanitizeUiText(self.allocator, guest_shortcut_label) catch return error.OutOfMemory;
        defer self.allocator.free(clean_hint);

        const arena_alloc = self.arena.allocator();
        const header = std.fmt.allocPrint(arena_alloc, "[ VM \u{00B7} {s} ]", .{clean_sandbox}) catch return error.OutOfMemory;
        const hint = std.fmt.allocPrint(arena_alloc, "{s} agent", .{clean_hint}) catch return error.OutOfMemory;

        const content_start = x0 + 2;
        const content_end = x0 + rect.outer_w - 2;
        if (content_end <= content_start) return;
        const content_width = content_end - content_start;
        const hint_w = @min(displayWidth(hint), content_width);
        if (hint_w > 0) {
            _ = try writeClippedText(win, arena_alloc, content_end - hint_w, y0, hint, hint_w, styles.hint);
        }
        const header_max: u16 = if (hint_w == 0)
            content_width
        else if (content_width > hint_w + 1)
            content_width - hint_w - 1
        else
            0;
        if (header_max > 0) {
            _ = try writeClippedText(win, arena_alloc, content_start, y0, header, header_max, styles.header);
        }
    }

    fn rebuildScreen(self: *Viewport) Error!void {
        const dims = screenDims(self.layout) orelse {
            if (self.screen) |*old| old.deinit(self.allocator);
            self.screen = null;
            return;
        };
        var new_screen = try vaxis.Screen.init(self.allocator, .{
            .rows = dims.rows,
            .cols = dims.cols,
            .x_pixel = 0,
            .y_pixel = 0,
        });
        errdefer new_screen.deinit(self.allocator);
        if (self.screen) |*old| old.deinit(self.allocator);
        self.screen = new_screen;
    }

    fn drawNotice(self: *Viewport, win: vaxis.Window) void {
        _ = self;
        win.clear();
        win.hideCursor();
        const width = @min(win.width, @as(u16, @intCast(notice_text.len)));
        for (0..width) |i| {
            win.writeCell(@intCast(i), 0, .{
                .char = .{ .grapheme = notice_text[i .. i + 1], .width = 1 },
                .style = .{ .bold = true },
            });
        }
    }

    fn drawRenderState(
        self: *Viewport,
        win: vaxis.Window,
        rs: *const ghostty.RenderState,
        reset_arena: bool,
        show_cursor: bool,
    ) Error!void {
        if (reset_arena) _ = self.arena.reset(.retain_capacity);
        win.clear();

        const rows_slice = rs.row_data.slice();
        const cells_lists = rows_slice.items(.cells);
        const range = rs.rowDataRange();

        for (range.start..range.end) |data_index| {
            const viewport_y = rs.viewportY(data_index);
            if (viewport_y < 0) continue;
            if (viewport_y >= win.height) continue;
            const y: u16 = @intCast(viewport_y);

            const cells_list = cells_lists[data_index];
            const raws = cells_list.items(.raw);
            const styles = cells_list.items(.style);
            const graphemes = cells_list.items(.grapheme);

            for (raws, styles, graphemes, 0..) |raw, style, grapheme, x| {
                if (x >= win.width) break;
                if (raw.wide == .spacer_tail) continue;

                const width: u8 = if (raw.wide == .wide) 2 else 1;
                if (@as(usize, x) + width > win.width) continue;
                const text = try self.cellText(raw, grapheme);
                const vx_style = try self.convertStyle(raw, style, rs);
                win.writeCell(@intCast(x), y, .{
                    .char = .{ .grapheme = text, .width = width },
                    .style = vx_style,
                });
            }
        }

        if (show_cursor) {
            const cursor = rs.cursor;
            win.setCursorShape(cursorShape(cursor.visual_style, cursor.blinking));
            win.hideCursor();
            if (cursor.visible) {
                if (cursor.viewport) |vp| {
                    if (vp.x < win.width and vp.y < win.height) {
                        win.showCursor(@intCast(vp.x), @intCast(vp.y));
                    }
                }
            }
        }

        const fg = rs.colors.foreground;
        const bg = rs.colors.background;
        win.replaceDefaultColors(
            .{ .rgb = .{ fg.r, fg.g, fg.b } },
            .{ .rgb = .{ bg.r, bg.g, bg.b } },
        );
    }

    fn cellText(self: *Viewport, raw: ghostty.Cell, grapheme: []const u21) Error![]const u8 {
        if (raw.hasGrapheme() and grapheme.len > 0) {
            const buf = try self.arena.allocator().alloc(u8, (grapheme.len + 1) * 4);
            var len: usize = 0;
            if (std.unicode.utf8Encode(raw.codepoint(), buf)) |base_len| {
                len = base_len;
            } else |_| {}
            for (grapheme) |cp| {
                var encoded: [4]u8 = undefined;
                const n = std.unicode.utf8Encode(cp, &encoded) catch continue;
                @memcpy(buf[len..][0..n], encoded[0..n]);
                len += n;
            }
            if (len == 0) return " ";
            return buf[0..len];
        }
        if (!raw.hasText()) return " ";
        const cp = raw.codepoint();
        if (cp == 0) return " ";
        if (cp >= 32 and cp < 127) {
            return ascii_table[@as(usize, cp) - 32][0..];
        }
        const buf = try self.arena.allocator().alloc(u8, 4);
        const n = std.unicode.utf8Encode(cp, buf) catch return " ";
        return buf[0..n];
    }

    fn convertStyle(
        self: *Viewport,
        raw: ghostty.Cell,
        style_in: ghostty.Style,
        rs: *const ghostty.RenderState,
    ) Error!vaxis.Style {
        _ = self;
        var style: ghostty.Style = .{};
        if (raw.style_id != 0) style = style_in;

        var result = vaxis.Style{
            .fg = mapColor(style.fg_color),
            .bg = mapColor(style.bg_color),
            .ul = mapColor(style.underline_color),
            .ul_style = switch (style.flags.underline) {
                .single => .single,
                .double => .double,
                .curly => .curly,
                .dotted => .dotted,
                .dashed => .dashed,
                else => .off,
            },
            .bold = style.flags.bold,
            .dim = style.flags.faint,
            .italic = style.flags.italic,
            .blink = style.flags.blink,
            .reverse = style.flags.inverse,
            .invisible = style.flags.invisible,
            .strikethrough = style.flags.strikethrough,
        };

        switch (raw.content_tag) {
            .bg_color_palette => {
                result.bg = .{ .index = raw.content.color_palette.data };
            },
            .bg_color_rgb => {
                const rgb = raw.content.color_rgb;
                result.bg = .{ .rgb = .{ rgb.r, rgb.g, rgb.b } };
            },
            else => {},
        }
        _ = rs;
        return result;
    }
};

fn screenWindow(screen: *vaxis.Screen) vaxis.Window {
    return .{
        .x_off = 0,
        .y_off = 0,
        .parent_x_off = 0,
        .parent_y_off = 0,
        .width = screen.width,
        .height = screen.height,
        .screen = screen,
    };
}

fn mapColor(color: ghostty.Style.Color) vaxis.Color {
    return switch (color.value()) {
        .none => .default,
        .palette => |idx| .{ .index = idx },
        .rgb => |rgb| .{ .rgb = .{ rgb.r, rgb.g, rgb.b } },
    };
}

fn cursorShape(style: ghostty.CursorStyle, blinking: bool) vaxis.Cell.CursorShape {
    return switch (style) {
        .bar => if (blinking) .beam_blink else .beam,
        .underline => if (blinking) .underline_blink else .underline,
        .block => if (blinking) .block_blink else .block,
        .block_hollow => if (blinking) .block_blink else .block,
    };
}

test "TRM-RND-001.I1 viewport geometry reserves one status row" {
    // @test(TRM-RND-001.I1#0ad05101)
    const allocator = std.testing.allocator;
    var vp = try Viewport.init(allocator, 120, 40);
    defer vp.deinit();
    try std.testing.expect(!vp.paused());
    try std.testing.expectEqual(@as(u16, 120), vp.layout.cols);
    try std.testing.expectEqual(@as(u16, 39), vp.layout.rows);
    try std.testing.expectEqual(@as(u16, 39), vp.statusRow());
    try std.testing.expectEqual(@as(u16, 120), vp.screenSize().cols);
    try std.testing.expectEqual(@as(u16, 39), vp.screenSize().rows);

    try vp.resize(100, 30);
    try std.testing.expectEqual(@as(u16, 100), vp.layout.cols);
    try std.testing.expectEqual(@as(u16, 29), vp.layout.rows);
    try std.testing.expectEqual(@as(u16, 29), vp.statusRow());
    try std.testing.expectEqual(@as(u16, 100), vp.screenSize().cols);
    try std.testing.expectEqual(@as(u16, 29), vp.screenSize().rows);
}

test "TRM-RND-001.E1 minimum size pauses PTY draws, shows notice and resumes" {
    // @test(TRM-RND-001.E1#cd2d4787)
    const allocator = std.testing.allocator;
    var state = try vt.VtState.init(allocator, 40, 10);
    defer state.deinit();
    try state.feed("AGENT-TEXT");

    var vp = try Viewport.init(allocator, 8, 5);
    defer vp.deinit();
    try std.testing.expect(vp.paused());
    try vp.draw(state);
    try std.testing.expectEqual(@as(usize, 0), vp.frames_drawn);
    try std.testing.expectEqual(@as(usize, 1), vp.paused_draws);
    const paused_first = vp.screen.?.readCell(0, 0).?;
    try std.testing.expectEqualStrings("T", paused_first.char.grapheme);

    try vp.resize(12, 1);
    try std.testing.expect(vp.paused());
    try vp.draw(state);
    try std.testing.expectEqual(@as(usize, 2), vp.paused_draws);

    var vp_small_width = try Viewport.init(allocator, 9, 10);
    defer vp_small_width.deinit();
    try std.testing.expect(vp_small_width.paused());

    try vp.resize(40, 12);
    try std.testing.expect(!vp.paused());
    try std.testing.expectEqual(@as(u16, 40), vp.layout.cols);
    try std.testing.expectEqual(@as(u16, 11), vp.layout.rows);
    try vp.draw(state);
    try std.testing.expectEqual(@as(usize, 1), vp.frames_drawn);
    const cell = vp.screen.?.readCell(0, 0).?;
    try std.testing.expectEqualStrings("A", cell.char.grapheme);
}

test "TRM-RND-001.I3 libvaxis receives attributes, truecolor, palette and cursor" {
    // @test(TRM-RND-001.I3#f7d7f045)
    const allocator = std.testing.allocator;
    var state = try vt.VtState.init(allocator, 30, 8);
    defer state.deinit();
    // Row 1: bold/italic/underline/inverse truecolor A, palette B.
    // Cursor to row 3 col 5 with a blinking beam cursor.
    try state.feed(
        "\x1b[1;3;4;7;38;2;12;34;56;48;2;200;100;50mA" ++
            "\x1b[0;38;5;200mB\x1b[3;5H\x1b[5 q",
    );

    var vp = try Viewport.init(allocator, 30, 8);
    defer vp.deinit();
    try vp.draw(state);

    const a = vp.screen.?.readCell(0, 0).?;
    try std.testing.expectEqualStrings("A", a.char.grapheme);
    try std.testing.expect(a.style.bold);
    try std.testing.expect(a.style.italic);
    try std.testing.expect(a.style.reverse);
    try std.testing.expectEqual(vaxis.Cell.Style.Underline.single, a.style.ul_style);
    try std.testing.expectEqual(vaxis.Color{ .rgb = .{ 12, 34, 56 } }, a.style.fg);
    try std.testing.expectEqual(vaxis.Color{ .rgb = .{ 200, 100, 50 } }, a.style.bg);

    const b = vp.screen.?.readCell(1, 0).?;
    try std.testing.expectEqualStrings("B", b.char.grapheme);
    try std.testing.expectEqual(vaxis.Color{ .index = 200 }, b.style.fg);

    try std.testing.expect(vp.screen.?.cursor_vis);
    try std.testing.expectEqual(@as(u16, 2), vp.screen.?.cursor.row);
    try std.testing.expectEqual(@as(u16, 4), vp.screen.?.cursor.col);
    try std.testing.expectEqual(vaxis.Cell.CursorShape.beam_blink, vp.screen.?.cursor_shape);

    try state.feed("\x1b[?25l");
    try vp.draw(state);
    try std.testing.expect(!vp.screen.?.cursor_vis);
}

test "TRM-RND-001.I5 held synchronized output defers frame until release" {
    // @test(TRM-RND-001.I5#14897ac3)
    const allocator = std.testing.allocator;
    var state = try vt.VtState.init(allocator, 30, 8);
    defer state.deinit();

    var vp = try Viewport.init(allocator, 30, 8);
    defer vp.deinit();

    try state.feed("\x1b[?2026h\x1b[38;2;1;2;3mHIDDEN");
    try vp.draw(state);
    try std.testing.expectEqual(@as(usize, 0), vp.frames_drawn);
    try std.testing.expectEqual(@as(usize, 1), vp.frames_deferred);
    try std.testing.expectEqualStrings(" ", vp.screen.?.readCell(0, 0).?.char.grapheme);

    try state.feed("\x1b[?2026l");
    try vp.draw(state);
    try std.testing.expectEqual(@as(usize, 1), vp.frames_drawn);
    try std.testing.expectEqual(@as(usize, 1), vp.frames_deferred);
    const cell = vp.screen.?.readCell(0, 0).?;
    try std.testing.expectEqualStrings("H", cell.char.grapheme);
    try std.testing.expectEqual(vaxis.Color{ .rgb = .{ 1, 2, 3 } }, cell.style.fg);
}

test "TRM-RND-001.S2 truecolor frame renders coherently through libvaxis" {
    // @integration(TRM-RND-001.S2#68477f45)
    const allocator = std.testing.allocator;
    var state = try vt.VtState.init(allocator, 80, 24);
    defer state.deinit();
    try state.feed(
        "\x1b[?2026h\x1b[2J\x1b[H\x1b[38;2;12;34;56;48;2;200;100;50mRGB" ++
            "\x1b[?2026l",
    );

    var vp = try Viewport.init(allocator, 80, 25);
    defer vp.deinit();
    try vp.draw(state);
    const cell = vp.screen.?.readCell(0, 0).?;
    try std.testing.expectEqualStrings("R", cell.char.grapheme);
    try std.testing.expectEqual(vaxis.Color{ .rgb = .{ 12, 34, 56 } }, cell.style.fg);
    try std.testing.expectEqual(vaxis.Color{ .rgb = .{ 200, 100, 50 } }, cell.style.bg);

    var env_map = try std.testing.environ.createMap(allocator);
    defer env_map.deinit();
    var vx = try vaxis.Vaxis.init(std.testing.io, allocator, &env_map, .{});
    var setup_writer: std.Io.Writer.Allocating = .init(allocator);
    defer setup_writer.deinit();
    var frame_writer: std.Io.Writer.Allocating = .init(allocator);
    defer frame_writer.deinit();
    var deinit_writer: std.Io.Writer.Allocating = .init(allocator);
    defer deinit_writer.deinit();
    defer vx.deinit(allocator, &deinit_writer.writer);

    try vx.resize(allocator, &setup_writer.writer, .{
        .rows = 25,
        .cols = 80,
        .x_pixel = 0,
        .y_pixel = 0,
    });
    // Close the synchronized update opened by resize before drawing the frame.
    try vx.render(&setup_writer.writer);
    const viewport_window = vx.window().child(.{ .height = 24 });
    try vp.drawIntoWindow(viewport_window, state);
    try vx.render(&frame_writer.writer);
    const output = frame_writer.written();

    const sync_start = std.mem.indexOf(u8, output, "\x1b[?2026h") orelse return error.TestUnexpectedResult;
    const sync_end = std.mem.indexOf(u8, output, "\x1b[?2026l") orelse return error.TestUnexpectedResult;
    const rgb_fg = std.mem.indexOf(u8, output, "38:2:12:34:56") orelse return error.TestUnexpectedResult;
    const rgb_bg = std.mem.indexOf(u8, output, "48:2:200:100:50") orelse return error.TestUnexpectedResult;
    try std.testing.expect(sync_start < rgb_fg);
    try std.testing.expect(rgb_fg < rgb_bg);
    try std.testing.expect(rgb_bg < sync_end);
}

test "TRM-RND-001.I3 multi-codepoint graphemes preserve base codepoint in order" {
    // @test(TRM-RND-001.I3#f7d7f045)
    const allocator = std.testing.allocator;
    var state = try vt.VtState.init(allocator, 20, 4);
    defer state.deinit();
    try state.feed("e\u{0301}X\r\n\u{26A0}\u{FE0F}Y");

    var vp = try Viewport.init(allocator, 20, 5);
    defer vp.deinit();
    try vp.draw(state);

    const e_acute = vp.screen.?.readCell(0, 0).?;
    try std.testing.expectEqualStrings("e\u{0301}", e_acute.char.grapheme);
    const x_cell = vp.screen.?.readCell(1, 0).?;
    try std.testing.expectEqualStrings("X", x_cell.char.grapheme);

    const warn = vp.screen.?.readCell(0, 1).?;
    try std.testing.expectEqualStrings("\u{26A0}\u{FE0F}", warn.char.grapheme);
    var found_y = false;
    for (1..4) |col| {
        if (vp.screen.?.readCell(@intCast(col), 1)) |cell| {
            if (std.mem.eql(u8, cell.char.grapheme, "Y")) found_y = true;
        }
    }
    try std.testing.expect(found_y);

    const row0 = try state.rowText(allocator, 0);
    defer allocator.free(row0);
    try std.testing.expectEqualStrings("e\u{0301}X", row0);
    const row1 = try state.rowText(allocator, 1);
    defer allocator.free(row1);
    try std.testing.expectEqualStrings("\u{26A0}\u{FE0F}Y", row1);
}

test "TRM-RND-001.I3 dim, strikethrough and background-only cells transfer to vaxis" {
    // @test(TRM-RND-001.I3#f7d7f045)
    const allocator = std.testing.allocator;
    var state = try vt.VtState.init(allocator, 20, 4);
    defer state.deinit();
    try state.feed("\x1b[2mD\x1b[0;9mS\x1b[0;48;2;10;20;30m \x1b[0m");

    var vp = try Viewport.init(allocator, 20, 5);
    defer vp.deinit();
    try vp.draw(state);

    const dim_cell = vp.screen.?.readCell(0, 0).?;
    try std.testing.expectEqualStrings("D", dim_cell.char.grapheme);
    try std.testing.expect(dim_cell.style.dim);

    const strike_cell = vp.screen.?.readCell(1, 0).?;
    try std.testing.expectEqualStrings("S", strike_cell.char.grapheme);
    try std.testing.expect(strike_cell.style.strikethrough);

    const bg_cell = vp.screen.?.readCell(2, 0).?;
    try std.testing.expectEqualStrings(" ", bg_cell.char.grapheme);
    try std.testing.expectEqual(vaxis.Color{ .rgb = .{ 10, 20, 30 } }, bg_cell.style.bg);
}

test "TRM-RND-001.I5 drawIntoWindow redraws cached pre-hold frame while held" {
    // @test(TRM-RND-001.I5#14897ac3)
    const allocator = std.testing.allocator;
    var state = try vt.VtState.init(allocator, 20, 4);
    defer state.deinit();
    try state.feed("PRE");

    var vp = try Viewport.init(allocator, 20, 5);
    defer vp.deinit();

    var screen = try vaxis.Screen.init(allocator, .{
        .rows = 4,
        .cols = 20,
        .x_pixel = 0,
        .y_pixel = 0,
    });
    defer screen.deinit(allocator);
    const win = screenWindow(&screen);

    try vp.drawIntoWindow(win, state);
    try std.testing.expectEqualStrings("P", screen.readCell(0, 0).?.char.grapheme);

    win.clear();
    try state.feed("\x1b[?2026h\x1b[HNEW");
    try std.testing.expect(state.synchronizedOutputHeld());
    try vp.drawIntoWindow(win, state);
    try std.testing.expectEqual(@as(usize, 1), vp.frames_deferred);
    try std.testing.expectEqualStrings("P", screen.readCell(0, 0).?.char.grapheme);

    try state.feed("\x1b[?2026l");
    win.clear();
    try vp.drawIntoWindow(win, state);
    try std.testing.expectEqualStrings("N", screen.readCell(0, 0).?.char.grapheme);
}

test "TRM-RND-001.I3 out-of-bounds cursor hides cleanly" {
    // @test(TRM-RND-001.I3#f7d7f045)
    const allocator = std.testing.allocator;
    var state = try vt.VtState.init(allocator, 20, 10);
    defer state.deinit();
    try state.feed("x\x1b[10;1H");

    var vp = try Viewport.init(allocator, 20, 6);
    defer vp.deinit();
    try vp.draw(state);
    try std.testing.expect(!vp.screen.?.cursor_vis);
}

test "TRM-RND-001 OOM paths in viewport init free memory" {
    const Impl = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var vp = try Viewport.init(allocator, 20, 5);
            defer vp.deinit();
            try vp.resize(30, 8);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

test "TRM-RND-001.I1 floating VM rect geometry matches centered margins and fallback" {
    // @test(TRM-RND-001.I1#0ad05101)
    const r = floatingVmRect(120, 40);
    try std.testing.expect(r.bordered);
    try std.testing.expectEqual(FloatingVmRect{
        .outer_x = 10,
        .outer_y = 3,
        .outer_w = 100,
        .outer_h = 33,
        .inner_x = 11,
        .inner_y = 4,
        .inner_w = 98,
        .inner_h = 31,
        .bordered = true,
    }, r);
    try std.testing.expectEqual(@as(u16, 98), r.inner_w);
    try std.testing.expectEqual(@as(u16, 31), r.inner_h);

    const small_w = floatingVmRect(23, 40);
    try std.testing.expect(!small_w.bordered);
    try std.testing.expectEqual(FloatingVmRect{
        .outer_x = 0,
        .outer_y = 0,
        .outer_w = 23,
        .outer_h = 39,
        .inner_x = 0,
        .inner_y = 0,
        .inner_w = 23,
        .inner_h = 39,
        .bordered = false,
    }, small_w);

    const small_h = floatingVmRect(80, 9);
    try std.testing.expect(!small_h.bordered);
    try std.testing.expectEqual(@as(u16, 80), small_h.inner_w);
    try std.testing.expectEqual(@as(u16, 8), small_h.inner_h);

    const min_bordered = floatingVmRect(24, 10);
    try std.testing.expect(min_bordered.bordered);
    try std.testing.expectEqual(@as(u16, 2), min_bordered.outer_x);
    try std.testing.expectEqual(@as(u16, 1), min_bordered.outer_y);
    try std.testing.expectEqual(@as(u16, 20), min_bordered.outer_w);
    try std.testing.expectEqual(@as(u16, 7), min_bordered.outer_h);
    try std.testing.expectEqual(@as(u16, 18), min_bordered.inner_w);
    try std.testing.expectEqual(@as(u16, 5), min_bordered.inner_h);

    const cases = [_][2]u16{ .{ 80, 24 }, .{ 100, 30 }, .{ 200, 60 }, .{ 24, 10 }, .{ 25, 11 } };
    for (cases) |c| {
        const cr = floatingVmRect(c[0], c[1]);
        try std.testing.expect(cr.bordered);
        try std.testing.expectEqual(cr.outer_x + 1, cr.inner_x);
        try std.testing.expectEqual(cr.outer_y + 1, cr.inner_y);
        try std.testing.expectEqual(cr.outer_w - 2, cr.inner_w);
        try std.testing.expectEqual(cr.outer_h - 2, cr.inner_h);
        try std.testing.expect(cr.outer_x >= 2);
        try std.testing.expect(cr.outer_y >= 1);
        try std.testing.expect(cr.inner_w >= 1);
        try std.testing.expect(cr.inner_h >= 1);
    }
}

test "TRM-RND-001.I4 translateVmMouse rejects margins, border, status row and translates interior" {
    // @test(TRM-RND-001.I4#d56173be)
    try std.testing.expect(translateVmMouse(80, 24, .{ .col = 0, .row = 0, .button = .left }) == null);
    try std.testing.expect(translateVmMouse(80, 24, .{ .col = 6, .row = 2, .button = .left }) == null);
    try std.testing.expect(translateVmMouse(80, 24, .{ .col = 73, .row = 3, .button = .left }) == null);
    try std.testing.expect(translateVmMouse(80, 24, .{ .col = 7, .row = 20, .button = .left }) == null);
    try std.testing.expect(translateVmMouse(80, 24, .{ .col = 7, .row = 23, .button = .left }) == null);

    const translated = translateVmMouse(80, 24, .{
        .col = 10,
        .row = 6,
        .button = .right,
        .action = .release,
        .mods = .{ .ctrl = true },
    }) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u16, 3), translated.col);
    try std.testing.expectEqual(@as(u16, 3), translated.row);
    try std.testing.expectEqual(vt.MouseButton.right, translated.button);
    try std.testing.expectEqual(vt.MouseAction.release, translated.action);
    try std.testing.expect(translated.mods.ctrl);

    const fallback = translateVmMouse(20, 8, .{ .col = 4, .row = 6, .button = .left }) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u16, 4), fallback.col);
    try std.testing.expectEqual(@as(u16, 6), fallback.row);
    try std.testing.expect(translateVmMouse(20, 8, .{ .col = 4, .row = 7, .button = .left }) == null);
}

test "TRM-RND-001.S3 floating VM renders agent background, border, sanitized header and inner VT cursor" {
    // @integration(TRM-RND-001.S3#b45342a1)
    // @test(TRM-RND-001.I1#0ad05101)
    // @test(SEC-DSP-001.I1#537d2660)
    const allocator = std.testing.allocator;
    var vp = try Viewport.init(allocator, 120, 40);
    defer vp.deinit();
    const win = vp.window().?;

    var agent = try vt.VtState.init(allocator, 120, 39);
    defer agent.deinit();
    try agent.feed("\x1b[2J\x1b[HAGENT-BG-e\u{0301}");

    var vm = try vt.VtState.init(allocator, 98, 31);
    defer vm.deinit();
    try vm.feed("\x1b[2J\x1b[HVM-e\u{0301}\x1b[3;5H");

    try vp.drawFloatingVmFrame(
        win,
        agent,
        vm,
        "sandbox\u{202E}\x1b]0;HIDDEN",
        "Alt+G\x1b[31m\x07",
    );

    const bg = vp.screen.?.readCell(5, 0).?;
    try std.testing.expectEqualStrings("-", bg.char.grapheme);
    // Both agent background and VM interior non-ASCII graphemes remain valid in the shared frame arena.
    const bg_grapheme = vp.screen.?.readCell(9, 0).?;
    try std.testing.expectEqualStrings("e\u{0301}", bg_grapheme.char.grapheme);

    const corner = vp.screen.?.readCell(10, 3).?;
    try std.testing.expectEqualStrings("\u{256D}", corner.char.grapheme);
    try std.testing.expectEqual(vaxis.Color{ .rgb = .{ 0xc0, 0x84, 0xfc } }, corner.style.fg);
    const bottom_right = vp.screen.?.readCell(109, 35).?;
    try std.testing.expectEqualStrings("\u{256F}", bottom_right.char.grapheme);
    try std.testing.expectEqual(vaxis.Color{ .rgb = .{ 0xc0, 0x84, 0xfc } }, bottom_right.style.fg);
    const left_edge = vp.screen.?.readCell(10, 20).?;
    try std.testing.expectEqualStrings("\u{2502}", left_edge.char.grapheme);

    const vm_cell = vp.screen.?.readCell(11, 4).?;
    try std.testing.expectEqualStrings("V", vm_cell.char.grapheme);
    const vm_grapheme = vp.screen.?.readCell(14, 4).?;
    try std.testing.expectEqualStrings("e\u{0301}", vm_grapheme.char.grapheme);
    try std.testing.expect(vp.screen.?.cursor_vis);
    try std.testing.expectEqual(@as(u16, 6), vp.screen.?.cursor.row);
    try std.testing.expectEqual(@as(u16, 15), vp.screen.?.cursor.col);

    var header_chars: [512]u8 = undefined;
    var header_len: usize = 0;
    var col: u16 = 0;
    while (col < vp.screen.?.width) : (col += 1) {
        const cell = vp.screen.?.readCell(col, 3).?;
        if (cell.char.grapheme.len == 0) continue;
        if (header_len + cell.char.grapheme.len > header_chars.len) break;
        @memcpy(header_chars[header_len..][0..cell.char.grapheme.len], cell.char.grapheme);
        header_len += cell.char.grapheme.len;
    }
    const header_text = header_chars[0..header_len];
    try std.testing.expect(std.mem.indexOf(u8, header_text, "[ VM \u{00B7} sandbox ]") != null);
    try std.testing.expect(std.mem.indexOf(u8, header_text, "Alt+G agent") != null);
    try std.testing.expect(std.mem.indexOf(u8, header_text, "HIDDEN") == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, header_text, 0x1b) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, header_text, 0x07) == null);
}

test "TRM-RND-001.I7 floating VM renders centered VM splash with cursor hidden until first VM byte" {
    // @integration(TRM-RND-001.S4#68f4281d)
    // @test(TRM-RND-001.I7#45d2e166)
    // @test(TRM-RND-001.I1#0ad05101)
    // @test(SEC-DSP-001.I1#537d2660)
    const allocator = std.testing.allocator;
    var vp = try Viewport.init(allocator, 120, 40);
    defer vp.deinit();
    const win = vp.window().?;

    var agent = try vt.VtState.init(allocator, 120, 39);
    defer agent.deinit();
    try agent.feed("\x1b[2J\x1b[HAGENT-BG");
    var vm = try vt.VtState.init(allocator, 98, 31);
    defer vm.deinit();
    try vm.feed("\x1b[2J\x1b[HVM-LIVE");

    var splash_renderer = splash.SplashRenderer.init(allocator);
    defer splash_renderer.deinit();

    const rect = floatingVmRect(120, 40);
    try vp.drawFloatingVmFrameWithSplash(
        win,
        agent,
        vm,
        "sandbox\u{202E}\x1b]0;HIDDEN",
        "Alt+G\x1b[31m\x07",
        &splash_renderer,
    );

    // Agent still visible behind the outer margins.
    const bg = vp.screen.?.readCell(0, 0).?;
    try std.testing.expectEqualStrings("A", bg.char.grapheme);
    // Floating VM border and sanitized header intact.
    const corner = vp.screen.?.readCell(rect.outer_x, rect.outer_y).?;
    try std.testing.expectEqualStrings("\u{256D}", corner.char.grapheme);
    try std.testing.expectEqual(vaxis.Color{ .rgb = .{ 0xc0, 0x84, 0xfc } }, corner.style.fg);
    var header_buf: [512]u8 = undefined;
    var header_len: usize = 0;
    var hcol: u16 = rect.outer_x;
    while (hcol < rect.outer_x + rect.outer_w and hcol < vp.screen.?.width) : (hcol += 1) {
        const cell = vp.screen.?.readCell(hcol, rect.outer_y).?;
        if (cell.char.grapheme.len > 0 and header_len + cell.char.grapheme.len <= header_buf.len) {
            @memcpy(header_buf[header_len..][0..cell.char.grapheme.len], cell.char.grapheme);
            header_len += cell.char.grapheme.len;
        }
    }
    const header_text = header_buf[0..header_len];
    try std.testing.expect(std.mem.indexOf(u8, header_text, "[ VM \u{00B7} sandbox ]") != null);
    try std.testing.expect(std.mem.indexOf(u8, header_text, "Alt+G agent") != null);
    try std.testing.expect(std.mem.indexOf(u8, header_text, "HIDDEN") == null);

    // Splash inside the inner VM subwindow: coral logo + sanitized status, cursor hidden.
    const coral = vaxis.Color{ .rgb = .{ 0xFA, 0x5D, 0x34 } };
    var saw_coral = false;
    var saw_status = false;
    var row: u16 = rect.inner_y;
    while (row < rect.inner_y + rect.inner_h and row < vp.screen.?.height) : (row += 1) {
        var line: [1024]u8 = undefined;
        var line_len: usize = 0;
        var col: u16 = rect.inner_x;
        while (col < rect.inner_x + rect.inner_w and col < vp.screen.?.width) : (col += 1) {
            const cell = vp.screen.?.readCell(col, row).?;
            if (cell.style.fg.eql(coral) or cell.style.bg.eql(coral)) saw_coral = true;
            if (cell.char.grapheme.len > 0 and line_len + cell.char.grapheme.len <= line.len) {
                @memcpy(line[line_len..][0..cell.char.grapheme.len], cell.char.grapheme);
                line_len += cell.char.grapheme.len;
            }
        }
        if (std.mem.indexOf(u8, line[0..line_len], "Starting VM shell in sandbox...") != null) saw_status = true;
    }
    try std.testing.expect(saw_coral);
    try std.testing.expect(saw_status);
    try std.testing.expect(!vp.screen.?.cursor_vis);

    // Live VM replaces the splash immediately once output exists.
    try vp.drawFloatingVmFrameWithSplash(win, agent, vm, "sandbox", "Alt+G", null);
    const live = vp.screen.?.readCell(rect.inner_x, rect.inner_y).?;
    try std.testing.expectEqualStrings("V", live.char.grapheme);
    try std.testing.expect(vp.screen.?.cursor_vis);
}

test "TRM-RND-001.I7 full-viewport VM splash uses compact fallback on small panes" {
    // @test(TRM-RND-001.I7#45d2e166)
    const allocator = std.testing.allocator;
    var vp = try Viewport.init(allocator, 30, 8);
    defer vp.deinit();
    const win = vp.window().?;
    var agent = try vt.VtState.init(allocator, 30, 7);
    defer agent.deinit();
    try agent.feed("\x1b[2J\x1b[HAGENT");
    var vm = try vt.VtState.init(allocator, 30, 7);
    defer vm.deinit();
    var splash_renderer = splash.SplashRenderer.init(allocator);
    defer splash_renderer.deinit();
    try vp.drawFloatingVmFrameWithSplash(win, agent, vm, "sandbox", "Alt+G", &splash_renderer);
    var found = false;
    for (0..vp.screen.?.height) |r| {
        var line: [128]u8 = undefined;
        var len: usize = 0;
        for (0..vp.screen.?.width) |c| {
            const cell = vp.screen.?.readCell(@intCast(c), @intCast(r)).?;
            if (cell.char.grapheme.len > 0 and len + cell.char.grapheme.len <= line.len) {
                @memcpy(line[len..][0..cell.char.grapheme.len], cell.char.grapheme);
                len += cell.char.grapheme.len;
            }
        }
        if (std.mem.indexOf(u8, line[0..len], "perithek \u{00B7} Starting VM...") != null) found = true;
    }
    try std.testing.expect(found);
    try std.testing.expect(!vp.screen.?.cursor_vis);
    for (0..vp.screen.?.height) |r| {
        for (0..vp.screen.?.width) |c| {
            const cell = vp.screen.?.readCell(@intCast(c), @intCast(r)).?;
            try std.testing.expect(!std.mem.eql(u8, cell.char.grapheme, "\u{256D}"));
        }
    }
}

test "TRM-RND-001.I1 floating VM falls back to full viewport when too small" {
    // @test(TRM-RND-001.I1#0ad05101)
    const allocator = std.testing.allocator;
    var vp = try Viewport.init(allocator, 20, 8);
    defer vp.deinit();
    const win = vp.window().?;
    var agent = try vt.VtState.init(allocator, 20, 7);
    defer agent.deinit();
    try agent.feed("\x1b[2J\x1b[HAGENT");
    var vm = try vt.VtState.init(allocator, 20, 7);
    defer vm.deinit();
    try vm.feed("\x1b[2J\x1b[HFULL-VM");
    try vp.drawFloatingVmFrame(win, agent, vm, "sandbox", "Alt+G");
    const cell = vp.screen.?.readCell(0, 0).?;
    try std.testing.expectEqualStrings("F", cell.char.grapheme);
    for (0..vp.screen.?.height) |row| {
        for (0..vp.screen.?.width) |col| {
            const c = vp.screen.?.readCell(@intCast(col), @intCast(row)).?;
            try std.testing.expect(!std.mem.eql(u8, c.char.grapheme, "\u{256D}"));
        }
    }
}

test "TRM-RND-001.TUI-THM-001 floating VM frame follows active palette border and base surface" {
    const allocator = std.testing.allocator;
    const previous = config.config.activePalette();
    defer config.config.setActivePalette(previous);
    var palette = previous;
    palette.border_vm = .{ 0x7c, 0x3a, 0xed };
    palette.surface_base = .{ 0xee, 0xf2, 0xf6 };
    palette.text_secondary = .{ 0x47, 0x55, 0x69 };
    config.config.setActivePalette(palette);

    var vp = try Viewport.init(allocator, 120, 40);
    defer vp.deinit();
    const win = vp.window().?;
    var agent = try vt.VtState.init(allocator, 120, 39);
    defer agent.deinit();
    try agent.feed("\x1b[2J\x1b[HA");
    var vm = try vt.VtState.init(allocator, 98, 31);
    defer vm.deinit();
    try vm.feed("\x1b[2J\x1b[HVM");
    try vp.drawFloatingVmFrame(win, agent, vm, "sandbox", "Alt+G");

    const rect = floatingVmRect(120, 40);
    const corner = vp.screen.?.readCell(rect.outer_x, rect.outer_y).?;
    try std.testing.expectEqual(vaxis.Color{ .rgb = .{ 0x7c, 0x3a, 0xed } }, corner.style.fg);
    try std.testing.expectEqual(vaxis.Color{ .rgb = .{ 0xee, 0xf2, 0xf6 } }, corner.style.bg);
}

test "TRM-RND-001.I1 floating VM rendering OOM paths free memory" {
    const Impl = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var vp = try Viewport.init(allocator, 120, 40);
            defer vp.deinit();
            const win = vp.window().?;
            var agent = try vt.VtState.init(allocator, 120, 39);
            defer agent.deinit();
            try agent.feed("AGENT");
            var vm = try vt.VtState.init(allocator, 98, 31);
            defer vm.deinit();
            try vm.feed("VM");
            try vp.drawFloatingVmFrame(win, agent, vm, "sandbox\x1b[31m", "Alt+G");
            var splash_renderer = splash.SplashRenderer.init(allocator);
            defer splash_renderer.deinit();
            try vp.drawFloatingVmFrameWithSplash(win, agent, vm, "sandbox\x1b[31m", "Alt+G", &splash_renderer);
            try vp.drawFloatingVmFrameWithSplash(win, agent, vm, "sandbox", "Alt+G", null);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

test "TRM-RND-001.I1 SplitLayout computes exact panes and 1-cell divider on all four edges" {
    // @test(TRM-RND-001.I1#0ad05101)
    const bottom = computeSplitLayout(120, 40, .bottom, 35);
    try std.testing.expect(bottom.active);
    try std.testing.expect(!bottom.fallback);
    try std.testing.expectEqual(@as(u16, 120), bottom.viewport_cols);
    try std.testing.expectEqual(@as(u16, 39), bottom.viewport_rows);
    try std.testing.expectEqual(PaneRect{ .x = 0, .y = 0, .width = 120, .height = 25 }, bottom.agent);
    try std.testing.expectEqual(PaneRect{ .x = 0, .y = 25, .width = 120, .height = 1 }, bottom.dividerRect());
    try std.testing.expectEqual(PaneRect{ .x = 0, .y = 26, .width = 120, .height = 13 }, bottom.split);
    try std.testing.expect(bottom.divider.horizontal);

    const top = computeSplitLayout(120, 40, .top, 35);
    try std.testing.expect(top.active);
    try std.testing.expectEqual(PaneRect{ .x = 0, .y = 0, .width = 120, .height = 13 }, top.split);
    try std.testing.expectEqual(PaneRect{ .x = 0, .y = 13, .width = 120, .height = 1 }, top.dividerRect());
    try std.testing.expectEqual(PaneRect{ .x = 0, .y = 14, .width = 120, .height = 25 }, top.agent);
    try std.testing.expect(top.divider.horizontal);

    const left = computeSplitLayout(120, 40, .left, 35);
    try std.testing.expect(left.active);
    try std.testing.expectEqual(PaneRect{ .x = 0, .y = 0, .width = 42, .height = 39 }, left.split);
    try std.testing.expectEqual(PaneRect{ .x = 42, .y = 0, .width = 1, .height = 39 }, left.dividerRect());
    try std.testing.expectEqual(PaneRect{ .x = 43, .y = 0, .width = 77, .height = 39 }, left.agent);
    try std.testing.expect(!left.divider.horizontal);

    const right = computeSplitLayout(120, 40, .right, 35);
    try std.testing.expect(right.active);
    try std.testing.expectEqual(PaneRect{ .x = 0, .y = 0, .width = 77, .height = 39 }, right.agent);
    try std.testing.expectEqual(PaneRect{ .x = 77, .y = 0, .width = 1, .height = 39 }, right.dividerRect());
    try std.testing.expectEqual(PaneRect{ .x = 78, .y = 0, .width = 42, .height = 39 }, right.split);
    try std.testing.expect(!right.divider.horizontal);

    // Every active layout tiles W x (H - 1) exactly with a 1-cell divider.
    const layouts = [_]SplitLayout{ bottom, top, left, right };
    for (layouts) |layout| {
        const total = @as(u32, layout.agent.width) * @as(u32, layout.agent.height) +
            @as(u32, layout.split.width) * @as(u32, layout.split.height) +
            @as(u32, layout.divider.width) * @as(u32, layout.divider.height);
        try std.testing.expectEqual(@as(u32, 120) * 39, total);
    }
}

test "TRM-RND-001.I1 SplitLayout honors 20..70 percent and min-pane fallback bounds" {
    // @test(TRM-RND-001.I1#0ad05101)
    // Percent is applied to the full W or H-1 dimension before a 1-cell divider.
    const pct_cases = [_]struct { pct: u8, expect_split_rows: u16, expect_agent_rows: u16 }{
        .{ .pct = 20, .expect_split_rows = 7, .expect_agent_rows = 31 },
        .{ .pct = 35, .expect_split_rows = 13, .expect_agent_rows = 25 },
        .{ .pct = 50, .expect_split_rows = 19, .expect_agent_rows = 19 },
        .{ .pct = 70, .expect_split_rows = 27, .expect_agent_rows = 11 },
    };
    for (pct_cases) |case| {
        const layout = computeSplitLayout(120, 40, .bottom, case.pct);
        try std.testing.expect(layout.active);
        try std.testing.expectEqual(case.expect_split_rows, layout.split.height);
        try std.testing.expectEqual(case.expect_agent_rows, layout.agent.height);
        try std.testing.expectEqual(@as(u16, 1), layout.divider.height);
    }

    // Exactly 4 rows / 16 cols is allowed; one cell below falls back to single-pane agent.
    const min_rows_ok = computeSplitLayout(80, 21, .bottom, 20);
    try std.testing.expect(min_rows_ok.active);
    try std.testing.expectEqual(@as(u16, 4), min_rows_ok.split.height);
    try std.testing.expectEqual(@as(u16, 15), min_rows_ok.agent.height);

    const rows_fallback = computeSplitLayout(80, 20, .bottom, 20);
    try std.testing.expect(!rows_fallback.active);
    try std.testing.expect(rows_fallback.fallback);
    try std.testing.expectEqual(PaneRect{ .x = 0, .y = 0, .width = 80, .height = 19 }, rows_fallback.agent);
    try std.testing.expectEqual(@as(u16, 0), rows_fallback.divider.width);

    const min_cols_ok = computeSplitLayout(80, 24, .left, 20);
    try std.testing.expect(min_cols_ok.active);
    try std.testing.expectEqual(@as(u16, 16), min_cols_ok.split.width);
    try std.testing.expectEqual(@as(u16, 63), min_cols_ok.agent.width);

    const cols_fallback = computeSplitLayout(79, 24, .left, 20);
    try std.testing.expect(!cols_fallback.active);
    try std.testing.expect(cols_fallback.fallback);
    try std.testing.expectEqual(PaneRect{ .x = 0, .y = 0, .width = 79, .height = 23 }, cols_fallback.agent);

    const right_fallback = computeSplitLayout(40, 24, .right, 35);
    try std.testing.expect(!right_fallback.active);
    try std.testing.expectEqual(PaneRect{ .x = 0, .y = 0, .width = 40, .height = 23 }, right_fallback.agent);

    for ([_]config.SplitPosition{ .bottom, .top, .left, .right }) |position| {
        const tiny = computeSplitLayout(20, 8, position, 35);
        try std.testing.expect(!tiny.active);
        try std.testing.expect(tiny.fallback);
        try std.testing.expectEqual(PaneRect{ .x = 0, .y = 0, .width = 20, .height = 7 }, tiny.agent);
        try std.testing.expectEqual(@as(u16, 0), tiny.split.width);
        try std.testing.expectEqual(@as(u16, 0), tiny.split.height);
    }
}

test "TRM-RND-001.I1 S3 drawSplitFrame renders both panes and highlights focused divider on all edges" {
    // @integration(TRM-RND-001.S3#b45342a1)
    // @test(TRM-RND-001.I1#0ad05101)
    const allocator = std.testing.allocator;
    const previous = config.config.activePalette();
    defer config.config.setActivePalette(previous);
    var palette = previous;
    palette.border_dialog = .{ 0x11, 0x22, 0x33 };
    palette.border_vm = .{ 0x44, 0x55, 0x66 };
    palette.border_subtle = .{ 0x77, 0x88, 0x99 };
    palette.text_secondary = .{ 0xaa, 0xbb, 0xcc };
    palette.surface_selection = .{ 0x12, 0x34, 0x56 };
    config.config.setActivePalette(palette);
    const agent_accent = vaxis.Color{ .rgb = palette.border_dialog };
    const split_accent = vaxis.Color{ .rgb = palette.border_vm };

    for ([_]config.SplitPosition{ .bottom, .top, .left, .right }) |position| {
        var vp = try Viewport.init(allocator, 120, 40);
        defer vp.deinit();
        const win = vp.window().?;
        const layout = computeSplitLayout(120, 40, position, 35);
        var agent = try vt.VtState.init(allocator, layout.agent.width, layout.agent.height);
        defer agent.deinit();
        try agent.feed("\x1b[2J\x1b[HAGENT-LIVE");
        var split_state = try vt.VtState.init(allocator, layout.split.width, layout.split.height);
        defer split_state.deinit();
        try split_state.feed("\x1b[2J\x1b[HSPLIT-LIVE");

        try vp.drawSplitFrame(win, agent, split_state, position, 35, .agent, "sandbox");
        try std.testing.expectEqualStrings("A", vp.screen.?.readCell(layout.agent.x, layout.agent.y).?.char.grapheme);
        try std.testing.expectEqualStrings("S", vp.screen.?.readCell(layout.split.x, layout.split.y).?.char.grapheme);
        const divider_probe_x = layout.divider.x + layout.divider.width - 1;
        const divider_probe_y = layout.divider.y + layout.divider.height - 1;
        const agent_divider = vp.screen.?.readCell(divider_probe_x, divider_probe_y).?;
        try std.testing.expectEqual(agent_accent, agent_divider.style.fg);
        try std.testing.expect(agent_divider.style.bold);
        const expected_divider_glyph = if (layout.divider.horizontal) "\u{2500}" else "\u{2502}";
        if (layout.divider.horizontal) {
            // Right probe is beyond the right-aligned label at wide width; use center cell.
            const center = vp.screen.?.readCell(layout.divider.width / 2, layout.divider.y).?;
            try std.testing.expectEqualStrings(expected_divider_glyph, center.char.grapheme);
            try std.testing.expectEqual(agent_accent, center.style.fg);
        } else {
            // Lower half is plain divider glyph; top cell carries the focused vertical label.
            try std.testing.expectEqualStrings(expected_divider_glyph, agent_divider.char.grapheme);
        }

        try vp.drawSplitFrame(win, agent, split_state, position, 35, .split, "sandbox");
        const split_divider = vp.screen.?.readCell(divider_probe_x, divider_probe_y).?;
        try std.testing.expectEqual(split_accent, split_divider.style.fg);
        if (layout.divider.horizontal) {
            const center = vp.screen.?.readCell(layout.divider.width / 2, layout.divider.y).?;
            try std.testing.expectEqual(split_accent, center.style.fg);
        } else {
            const label_cell = vp.screen.?.readCell(layout.divider.x, layout.divider.y).?;
            try std.testing.expectEqualStrings("S", label_cell.char.grapheme);
            try std.testing.expectEqual(split_accent, label_cell.style.fg);
            try std.testing.expect(label_cell.style.bold);
        }

        // Both pane labels are present on horizontal dividers and differ in highlight.
        if (layout.divider.horizontal) {
            var line: [2048]u8 = undefined;
            var len: usize = 0;
            var col: u16 = 0;
            while (col < layout.divider.width) : (col += 1) {
                const cell = vp.screen.?.readCell(col, layout.divider.y).?;
                if (cell.char.grapheme.len > 0 and len + cell.char.grapheme.len <= line.len) {
                    @memcpy(line[len..][0..cell.char.grapheme.len], cell.char.grapheme);
                    len += cell.char.grapheme.len;
                }
            }
            try std.testing.expect(std.mem.indexOf(u8, line[0..len], "AGENT") != null);
            try std.testing.expect(std.mem.indexOf(u8, line[0..len], "SPLIT") != null);
        }
    }
}

test "TRM-RND-001.I7 split splash renders inside split pane and clears on live split content" {
    // @integration(TRM-RND-001.S4#68f4281d)
    // @test(TRM-RND-001.I7#45d2e166)
    const allocator = std.testing.allocator;
    var vp = try Viewport.init(allocator, 120, 60);
    defer vp.deinit();
    const win = vp.window().?;
    const layout = computeSplitLayout(120, 60, .bottom, 35);

    var agent = try vt.VtState.init(allocator, layout.agent.width, layout.agent.height);
    defer agent.deinit();
    try agent.feed("\x1b[2J\x1b[HA");
    var split_state = try vt.VtState.init(allocator, layout.split.width, layout.split.height);
    defer split_state.deinit();
    try split_state.feed("\x1b[2J\x1b[HS");
    var renderer = splash.SplashRenderer.init(allocator);
    defer renderer.deinit();

    try vp.drawSplitFrameWithSplash(
        win,
        agent,
        split_state,
        .bottom,
        35,
        .split,
        "sandbox\u{202E}\x1b]0;HIDDEN",
        null,
        &renderer,
    );
    const coral = vaxis.Color{ .rgb = .{ 0xFA, 0x5D, 0x34 } };
    var saw_coral = false;
    var saw_status = false;
    var row: u16 = layout.split.y;
    while (row < layout.split.y + layout.split.height) : (row += 1) {
        var line: [1024]u8 = undefined;
        var len: usize = 0;
        var col: u16 = layout.split.x;
        while (col < layout.split.x + layout.split.width) : (col += 1) {
            const cell = vp.screen.?.readCell(col, row).?;
            if (cell.style.fg.eql(coral) or cell.style.bg.eql(coral)) saw_coral = true;
            if (cell.char.grapheme.len > 0 and len + cell.char.grapheme.len <= line.len) {
                @memcpy(line[len..][0..cell.char.grapheme.len], cell.char.grapheme);
                len += cell.char.grapheme.len;
            }
        }
        if (std.mem.indexOf(u8, line[0..len], "Starting VM shell in sandbox...") != null) saw_status = true;
        try std.testing.expect(std.mem.indexOf(u8, line[0..len], "HIDDEN") == null);
    }
    try std.testing.expect(saw_coral);
    try std.testing.expect(saw_status);
    // Agent pane remains live while split shows its startup splash.
    try std.testing.expectEqualStrings("A", vp.screen.?.readCell(0, 0).?.char.grapheme);
    try std.testing.expect(!vp.screen.?.cursor_vis);

    try vp.drawSplitFrameWithSplash(win, agent, split_state, .bottom, 35, .split, "sandbox", null, null);
    try std.testing.expectEqualStrings("S", vp.screen.?.readCell(layout.split.x, layout.split.y).?.char.grapheme);
    try std.testing.expect(vp.screen.?.cursor_vis);
}

test "TRM-RND-001.I7 split frame preserves shared splash renderer across agent and split splash panes" {
    // @test(TRM-RND-001.I7#45d2e166)
    const allocator = std.testing.allocator;
    var vp = try Viewport.init(allocator, 120, 60);
    defer vp.deinit();
    const win = vp.window().?;
    const layout = computeSplitLayout(120, 60, .bottom, 35);
    var renderer = splash.SplashRenderer.init(allocator);
    defer renderer.deinit();

    try vp.drawSplitFrameWithSplash(
        win,
        null,
        null,
        .bottom,
        35,
        .agent,
        "demo",
        &renderer,
        &renderer,
    );
    var all_buf: [8192]u8 = undefined;
    var len: usize = 0;
    var row: u16 = 0;
    while (row < layout.viewport_rows) : (row += 1) {
        var col: u16 = 0;
        while (col < layout.viewport_cols) : (col += 1) {
            const cell = vp.screen.?.readCell(col, row).?;
            if (cell.char.grapheme.len > 0 and len + cell.char.grapheme.len <= all_buf.len) {
                @memcpy(all_buf[len..][0..cell.char.grapheme.len], cell.char.grapheme);
                len += cell.char.grapheme.len;
            }
        }
    }
    const all = all_buf[0..len];
    try std.testing.expect(std.mem.indexOf(u8, all, "Starting claude in demo...") != null);
    try std.testing.expect(std.mem.indexOf(u8, all, "Starting VM shell in demo...") != null);
}

test "TRM-RND-001.I1 split frame falls back to single-pane agent when min pane cannot fit" {
    // @test(TRM-RND-001.I1#0ad05101)
    const allocator = std.testing.allocator;
    var vp = try Viewport.init(allocator, 30, 8);
    defer vp.deinit();
    const win = vp.window().?;
    var agent = try vt.VtState.init(allocator, 30, 7);
    defer agent.deinit();
    try agent.feed("\x1b[2J\x1b[HAGENT-FULL");
    var split_state = try vt.VtState.init(allocator, 30, 7);
    defer split_state.deinit();
    try split_state.feed("\x1b[2J\x1b[HSPLIT");
    try vp.drawSplitFrame(win, agent, split_state, .bottom, 35, .split, "sandbox");
    try std.testing.expectEqualStrings("A", vp.screen.?.readCell(0, 0).?.char.grapheme);
    for (0..vp.screen.?.height) |row| {
        for (0..vp.screen.?.width) |col| {
            const cell = vp.screen.?.readCell(@intCast(col), @intCast(row)).?;
            try std.testing.expect(!std.mem.eql(u8, cell.char.grapheme, "\u{2500}"));
            try std.testing.expect(!std.mem.eql(u8, cell.char.grapheme, "\u{2502}"));
        }
    }
}

test "TRM-RND-001.I1 split plus floating VM composes layered frame with one shared arena" {
    // @test(TRM-RND-001.I1#0ad05101)
    // @test(TRM-RND-001.I7#45d2e166)
    const allocator = std.testing.allocator;
    var vp = try Viewport.init(allocator, 120, 40);
    defer vp.deinit();
    const win = vp.window().?;
    const layout = computeSplitLayout(120, 40, .bottom, 35);

    var agent = try vt.VtState.init(allocator, layout.agent.width, layout.agent.height);
    defer agent.deinit();
    try agent.feed("\x1b[2J\x1b[Ha\u{0301}GENT");
    var split_state = try vt.VtState.init(allocator, layout.split.width, layout.split.height);
    defer split_state.deinit();
    try split_state.feed("\x1b[2J\x1b[HS\u{0301}PLIT");
    var vm = try vt.VtState.init(allocator, 98, 31);
    defer vm.deinit();
    try vm.feed("\x1b[2J\x1b[H\u{03BB}VM");

    try vp.drawSplitWithFloatingVmFrameWithSplash(
        win,
        agent,
        split_state,
        vm,
        .bottom,
        35,
        .agent,
        "sandbox",
        "Alt+I",
        null,
        null,
        null,
    );

    // All three layers retain valid graphemes from the single frame arena.
    try std.testing.expectEqualStrings("a\u{0301}", vp.screen.?.readCell(0, 0).?.char.grapheme);
    try std.testing.expectEqualStrings("S\u{0301}", vp.screen.?.readCell(0, layout.split.y).?.char.grapheme);
    const vm_rect = floatingVmRect(120, 40);
    try std.testing.expectEqualStrings("\u{03BB}", vp.screen.?.readCell(vm_rect.inner_x, vm_rect.inner_y).?.char.grapheme);
    const corner = vp.screen.?.readCell(vm_rect.outer_x, vm_rect.outer_y).?;
    try std.testing.expectEqualStrings("\u{256D}", corner.char.grapheme);
    try std.testing.expectEqual(vaxis.Color{ .rgb = .{ 0xc0, 0x84, 0xfc } }, corner.style.fg);
}

test "TRM-RND-001.I4 split mouse hit-testing and coordinate translation across all edges" {
    // @test(TRM-RND-001.I4#d56173be)
    for ([_]config.SplitPosition{ .bottom, .top, .left, .right }) |position| {
        const layout = computeSplitLayout(120, 40, position, 35);
        const agent_hit = hitTestSplit(120, 40, position, 35, .{
            .col = layout.agent.x + 3,
            .row = layout.agent.y + 2,
            .button = .left,
            .action = .press,
        }) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(SplitFocus.agent, agent_hit.pane);
        try std.testing.expectEqual(@as(u16, 3), agent_hit.event.col);
        try std.testing.expectEqual(@as(u16, 2), agent_hit.event.row);

        const split_hit = hitTestSplit(120, 40, position, 35, .{
            .col = layout.split.x + 5,
            .row = layout.split.y + 1,
            .button = .right,
            .action = .release,
            .mods = .{ .shift = true },
        }) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(SplitFocus.split, split_hit.pane);
        try std.testing.expectEqual(@as(u16, 5), split_hit.event.col);
        try std.testing.expectEqual(@as(u16, 1), split_hit.event.row);
        try std.testing.expectEqual(vt.MouseButton.right, split_hit.event.button);
        try std.testing.expectEqual(vt.MouseAction.release, split_hit.event.action);
        try std.testing.expect(split_hit.event.mods.shift);

        const translated = translateSplitMouse(120, 40, position, 35, .{
            .col = layout.split.x + 5,
            .row = layout.split.y + 1,
            .button = .left,
        }) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(u16, 5), translated.col);
        try std.testing.expectEqual(@as(u16, 1), translated.row);
        try std.testing.expect(translateSplitMouse(120, 40, position, 35, .{
            .col = layout.agent.x,
            .row = layout.agent.y,
            .button = .left,
        }) == null);
        try std.testing.expect(translateSplitMouse(120, 40, position, 35, .{
            .col = layout.divider.x,
            .row = layout.divider.y,
            .button = .left,
        }) == null);
        const agent_translated = translateSplitAgentMouse(120, 40, position, 35, .{
            .col = layout.agent.x + 1,
            .row = layout.agent.y + 1,
            .button = .left,
        }) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(u16, 1), agent_translated.col);
        try std.testing.expectEqual(@as(u16, 1), agent_translated.row);
        try std.testing.expect(hitTestSplit(120, 40, position, 35, .{
            .col = 0,
            .row = 39,
            .button = .left,
        }) == null);
    }

    // Fallback layout hits the full-viewport agent only and never translates a split click.
    const fallback = hitTestSplit(30, 8, .bottom, 35, .{
        .col = 10,
        .row = 3,
        .button = .left,
    }) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(SplitFocus.agent, fallback.pane);
    try std.testing.expect(translateSplitMouse(30, 8, .bottom, 35, .{
        .col = 10,
        .row = 3,
        .button = .left,
    }) == null);
}

test "TRM-RND-001 split rendering OOM paths free memory" {
    const Impl = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var vp = try Viewport.init(allocator, 120, 40);
            defer vp.deinit();
            const win = vp.window().?;
            const layout = computeSplitLayout(120, 40, .bottom, 35);
            var agent = try vt.VtState.init(allocator, layout.agent.width, layout.agent.height);
            defer agent.deinit();
            try agent.feed("AGENT\u{0301}");
            var split_state = try vt.VtState.init(allocator, layout.split.width, layout.split.height);
            defer split_state.deinit();
            try split_state.feed("SPLIT\u{0301}");
            var vm = try vt.VtState.init(allocator, 98, 31);
            defer vm.deinit();
            try vm.feed("VM");
            var splash_renderer = splash.SplashRenderer.init(allocator);
            defer splash_renderer.deinit();
            try vp.drawSplitFrame(win, agent, split_state, .bottom, 35, .agent, "sandbox");
            try vp.drawSplitFrameWithSplash(win, agent, split_state, .bottom, 35, .split, "sandbox\x1b[31m", &splash_renderer, &splash_renderer);
            try vp.drawSplitWithFloatingVmFrameWithSplash(
                win,
                agent,
                split_state,
                vm,
                .left,
                50,
                .split,
                "sandbox\x1b[31m",
                "Alt+I\x07",
                &splash_renderer,
                &splash_renderer,
                &splash_renderer,
            );
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

test "TRM-RND-001.I1 I3 split frame preserves focused pane cursor position and shape" {
    // @test(TRM-RND-001.I1#0ad05101)
    // @test(TRM-RND-001.I3#f7d7f045)
    const allocator = std.testing.allocator;
    for ([_]config.SplitPosition{ .bottom, .top, .left, .right }) |position| {
        var vp = try Viewport.init(allocator, 120, 40);
        defer vp.deinit();
        const win = vp.window().?;
        const layout = computeSplitLayout(120, 40, position, 35);

        var agent = try vt.VtState.init(allocator, layout.agent.width, layout.agent.height);
        defer agent.deinit();
        // Steady bar cursor at (3, 1) inside agent pane.
        try agent.feed("\x1b[2J\x1b[2;4H\x1b[6 q");

        var split_state = try vt.VtState.init(allocator, layout.split.width, layout.split.height);
        defer split_state.deinit();
        // Steady underline cursor at (5, 2) inside split pane.
        try split_state.feed("\x1b[2J\x1b[3;6H\x1b[4 q");

        try vp.drawSplitFrame(win, agent, split_state, position, 35, .agent, "sandbox");
        try std.testing.expect(vp.screen.?.cursor_vis);
        try std.testing.expectEqual(layout.agent.x + 3, vp.screen.?.cursor.col);
        try std.testing.expectEqual(layout.agent.y + 1, vp.screen.?.cursor.row);
        try std.testing.expectEqual(vaxis.Cell.CursorShape.beam, vp.screen.?.cursor_shape);

        // Even while split shows a splash screen, AGENT focus keeps agent cursor visible.
        var renderer = splash.SplashRenderer.init(allocator);
        defer renderer.deinit();
        try vp.drawSplitFrameWithSplash(win, agent, split_state, position, 35, .agent, "sandbox", null, &renderer);
        try std.testing.expect(vp.screen.?.cursor_vis);
        try std.testing.expectEqual(layout.agent.x + 3, vp.screen.?.cursor.col);
        try std.testing.expectEqual(layout.agent.y + 1, vp.screen.?.cursor.row);

        try vp.drawSplitFrame(win, agent, split_state, position, 35, .split, "sandbox");
        try std.testing.expect(vp.screen.?.cursor_vis);
        try std.testing.expectEqual(layout.split.x + 5, vp.screen.?.cursor.col);
        try std.testing.expectEqual(layout.split.y + 2, vp.screen.?.cursor.row);
        try std.testing.expectEqual(vaxis.Cell.CursorShape.underline, vp.screen.?.cursor_shape);
    }
}

test "REVIEW-BUG terminal viewport writes width-2 glyph into last column" {
    const allocator = std.testing.allocator;
    var state = try vt.VtState.init(allocator, 20, 4);
    defer state.deinit();
    try state.feed("AAAAAAAAA\u{4E2D}");
    var vp = try Viewport.init(allocator, 10, 5);
    defer vp.deinit();
    try vp.draw(state);
    const cell = vp.screen.?.readCell(9, 0) orelse return error.TestUnexpectedResult;
    try std.testing.expect(cell.char.width <= 1);
}
