const std = @import("std");
const builtin = @import("builtin");
const security = @import("security");
const config = @import("config");
const sandbox = @import("sandbox");
const terminal = @import("terminal");
const vaxis = @import("vaxis");
const focus = @import("focus.zig");
const menu = @import("menu.zig");
const router_mod = @import("router.zig");
const selection_mod = @import("selection.zig");
const status_bar = @import("status_bar.zig");
const toast = @import("toast.zig");
const osc2 = @import("osc2.zig");
const theme_dialog = @import("theme_dialog.zig");
const settings_dialog = @import("settings_dialog.zig");
const tokens = @import("tokens.zig");

const VmSpinLock = struct {
    locked: std.atomic.Value(bool) = .init(false),

    fn acquire(self: *VmSpinLock) void {
        while (self.locked.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
            std.atomic.spinLoopHint();
        }
    }

    fn release(self: *VmSpinLock) void {
        self.locked.store(false, .release);
    }
};

/// Periodic non-blocking VM telemetry polling interval (`TUI-BAR-001.I6`).
pub const vm_stats_poll_interval_ms: u64 = 4000;

/// Non-blocking periodic VM stats poller running each backend query on a
/// short-lived worker thread so the live TUI loop never stalls (`TUI-BAR-001.I6`).
pub const VmStatsPoller = struct {
    allocator: std.mem.Allocator,
    backend: sandbox.backend.SbxBackend,
    sandbox_buf: [128]u8 = @splat(0),
    sandbox_len: usize = 0,
    interval_ms: u64 = vm_stats_poll_interval_ms,
    lock: VmSpinLock = .{},
    stats: ?status_bar.VmStats = null,
    prev_sample: ?sandbox.backend.VmProcSample = null,
    result_sample: ?sandbox.backend.VmProcSample = null,
    result_ok: bool = false,
    thread: ?std.Thread = null,
    in_flight: std.atomic.Value(bool) = .init(false),
    done: std.atomic.Value(bool) = .init(false),
    discard: std.atomic.Value(bool) = .init(false),
    last_start_ms: u64 = 0,
    has_started: bool = false,

    pub fn init(allocator: std.mem.Allocator, backend: sandbox.backend.SbxBackend, sandbox_name: []const u8) VmStatsPoller {
        var poller = VmStatsPoller{ .allocator = allocator, .backend = backend };
        const n = @min(sandbox_name.len, poller.sandbox_buf.len);
        @memcpy(poller.sandbox_buf[0..n], sandbox_name[0..n]);
        poller.sandbox_len = n;
        return poller;
    }

    pub fn sandboxName(self: *const VmStatsPoller) []const u8 {
        return self.sandbox_buf[0..self.sandbox_len];
    }

    fn worker(self: *VmStatsPoller) void {
        const sample_opt: ?sandbox.backend.VmProcSample = blk: {
            const name = self.sandboxName();
            switch (self.backend.fetchVmStats(self.allocator, name)) {
                .ok => |sample| break :blk sample,
                .err => |be_val| {
                    var be = be_val;
                    be.deinit(self.allocator);
                    break :blk null;
                },
            }
        };
        self.lock.acquire();
        defer self.lock.release();
        self.result_sample = sample_opt;
        self.result_ok = sample_opt != null;
        self.done.store(true, .release);
    }

    fn integrateIfDone(self: *VmStatsPoller) void {
        if (self.thread == null) return;
        if (!self.done.load(.acquire)) return;
        const thread = self.thread.?;
        self.thread = null;
        thread.join();
        self.in_flight.store(false, .release);
        self.lock.acquire();
        const ok = self.result_ok;
        const sample_opt = self.result_sample;
        self.result_sample = null;
        self.result_ok = false;
        self.lock.release();
        if (self.discard.swap(false, .acq_rel)) return;
        if (!ok) return;
        const sample = sample_opt orelse return;
        self.lock.acquire();
        const prev = self.prev_sample;
        self.prev_sample = sample;
        self.lock.release();
        const metrics = if (prev) |p|
            sandbox.backend.computeVmMetrics(p, sample)
        else
            sandbox.backend.computeVmMetrics(sample, sample);
        const vm = status_bar.VmStats{
            .cpu_percent = metrics.cpu_percent,
            .mem_used_bytes = metrics.mem_used_bytes,
            .mem_total_bytes = metrics.mem_total_bytes,
        };
        self.lock.acquire();
        self.stats = vm;
        self.lock.release();
    }

    fn startIfDue(self: *VmStatsPoller, now_ms: u64) void {
        if (self.thread != null) return;
        if (self.has_started and now_ms -| self.last_start_ms < self.interval_ms) return;
        if (self.in_flight.load(.acquire)) return;
        self.last_start_ms = now_ms;
        self.has_started = true;
        self.discard.store(false, .release);
        self.done.store(false, .release);
        self.result_sample = null;
        self.result_ok = false;
        self.in_flight.store(true, .release);
        self.thread = std.Thread.spawn(.{}, worker, .{self}) catch {
            self.in_flight.store(false, .release);
            return;
        };
    }

    fn clearVisible(self: *VmStatsPoller) void {
        self.lock.acquire();
        self.stats = null;
        self.lock.release();
        self.discard.store(true, .release);
    }

    /// Advances the poller without blocking; returns the current VM telemetry
    /// or null when offline/recreating (`TUI-BAR-001.I6`).
    pub fn update(self: *VmStatsPoller, now_ms: u64, offline: bool, recreating: bool) ?status_bar.VmStats {
        if (offline or recreating) {
            self.clearVisible();
            return null;
        }
        self.integrateIfDone();
        self.startIfDue(now_ms);
        self.lock.acquire();
        const current = self.stats;
        self.lock.release();
        return current;
    }

    /// Joins any in-flight worker thread at session teardown.
    pub fn deinit(self: *VmStatsPoller) void {
        if (self.thread) |thread| {
            self.discard.store(true, .release);
            thread.join();
            self.thread = null;
        }
        self.in_flight.store(false, .release);
    }
};

/// Maximum number of sanitized agent lines printed after a non-zero exit.
pub const max_exit_lines: usize = 20;
/// Maximum total sanitized bytes captured for the exit diagnostic.
pub const max_exit_tail_bytes: usize = 4096;

/// Bounded sanitized tail of visible agent lines captured before PTY teardown.
pub const ExitTail = struct {
    data: [max_exit_tail_bytes]u8 = undefined,
    len: usize = 0,
    starts: [max_exit_lines]usize = @splat(0),
    ends: [max_exit_lines]usize = @splat(0),
    count: usize = 0,

    /// Return line `index` (0-based, oldest captured line first).
    pub fn line(self: *const ExitTail, index: usize) []const u8 {
        if (index >= self.count) return self.data[0..0];
        return self.data[self.starts[index]..self.ends[index]];
    }

    /// Return all captured lines packed contiguously (no separators).
    pub fn bytes(self: *const ExitTail) []const u8 {
        return self.data[0..self.len];
    }
};

const CapturedLine = struct {
    owned: []u8,
};

fn utf8Prefix(text: []const u8, max_len: usize) []const u8 {
    var i: usize = 0;
    while (i < text.len) {
        const len = std.unicode.utf8ByteSequenceLength(text[i]) catch 1;
        const take = @min(len, text.len - i);
        if (i + take > max_len) break;
        i += take;
    }
    return text[0..i];
}

/// Capture up to the last 20 non-empty visible sanitized lines from `vt_state`.
pub fn captureExitTail(allocator: std.mem.Allocator, vt_state: *terminal.vt.VtState, out: *ExitTail) !void {
    out.* = .{};
    const rows = vt_state.rows();
    var collected: std.ArrayList(CapturedLine) = .empty;
    defer {
        for (collected.items) |item| {
            if (item.owned.len > 0) allocator.free(item.owned);
        }
        collected.deinit(allocator);
    }

    var total: usize = 0;
    var remaining_rows: usize = rows;
    while (remaining_rows > 0 and collected.items.len < max_exit_lines) {
        remaining_rows -= 1;
        const raw = vt_state.rowText(allocator, remaining_rows) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => continue,
        };
        defer allocator.free(raw);
        const cleaned = security.display.sanitizeUiText(allocator, raw) catch return error.OutOfMemory;
        const trimmed = std.mem.trim(u8, cleaned, " \t\r\n");
        if (trimmed.len == 0) {
            allocator.free(cleaned);
            continue;
        }
        const available = max_exit_tail_bytes - total;
        if (available == 0) {
            allocator.free(cleaned);
            break;
        }
        const take = if (trimmed.len > available) utf8Prefix(trimmed, available) else trimmed;
        if (take.len == 0) {
            allocator.free(cleaned);
            break;
        }
        const line_copy = allocator.dupe(u8, take) catch {
            allocator.free(cleaned);
            return error.OutOfMemory;
        };
        allocator.free(cleaned);
        collected.append(allocator, .{ .owned = line_copy }) catch {
            allocator.free(line_copy);
            return error.OutOfMemory;
        };
        total += line_copy.len;
        if (take.len < trimmed.len) break;
    }

    var pos: usize = 0;
    var idx: usize = collected.items.len;
    var out_index: usize = 0;
    while (idx > 0 and out_index < max_exit_lines) {
        idx -= 1;
        const line = collected.items[idx].owned;
        out.starts[out_index] = pos;
        @memcpy(out.data[pos..][0..line.len], line);
        pos += line.len;
        out.ends[out_index] = pos;
        out_index += 1;
    }
    out.count = out_index;
    out.len = pos;
}

const max_frame_write_retries: usize = 64;
const max_write_backoff_ms: u64 = 10;

fn sleepMs(ms: u64) void {
    var req = std.posix.timespec{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * std.time.ns_per_ms),
    };
    _ = std.c.nanosleep(&req, null);
}

fn writeBackoffMs(attempt: usize) u64 {
    const shift: u6 = @intCast(@min(attempt, 4));
    return @min(@as(u64, 1) << shift, max_write_backoff_ms);
}

/// Retry transient EAGAIN on rendered vaxis frames with bounded backoff.
/// Returns `error.WouldBlock` only when nothing was written yet; once a prefix
/// is on the wire the remainder is completed so a frame is never left partial.
fn writeFrameAll(fd: c_int, bytes: []const u8) osc2.WriteError!void {
    if (fd < 0) return error.WriteFailed;
    var offset: usize = 0;
    var retries: usize = 0;
    while (offset < bytes.len) {
        const rc = std.c.write(fd, bytes[offset..].ptr, bytes.len - offset);
        if (rc > 0) {
            offset += @intCast(rc);
            retries = 0;
            continue;
        }
        if (rc == 0) return error.WriteFailed;
        const err = std.posix.errno(rc);
        if (err == .INTR) continue;
        if (err == .AGAIN) {
            if (offset == 0 and retries >= max_frame_write_retries) return error.WouldBlock;
            retries += 1;
            sleepMs(writeBackoffMs(retries));
            continue;
        }
        return error.WriteFailed;
    }
}

fn writeFdBestEffort(fd: c_int, bytes: []const u8) void {
    if (fd < 0) return;
    var offset: usize = 0;
    while (offset < bytes.len) {
        const rc = std.c.write(fd, bytes[offset..].ptr, bytes.len - offset);
        if (rc > 0) {
            offset += @intCast(rc);
            continue;
        }
        if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
        return;
    }
}

/// Emit the post-alt-screen diagnostic for a non-zero agent exit.
pub fn emitExitDiagnostic(
    allocator: std.mem.Allocator,
    stderr_fd: c_int,
    agent_name: []const u8,
    code: u8,
    tail: *const ExitTail,
) void {
    if (stderr_fd < 0) return;
    const clean_agent = security.display.sanitizeUiText(allocator, agent_name) catch null;
    defer if (clean_agent) |a| allocator.free(a);
    const agent_text = if (clean_agent) |a| (if (a.len > 0) a else "agent") else "agent";
    const header_agent = if (agent_text.len > 128) utf8Prefix(agent_text, 128) else agent_text;
    var header_buf: [256]u8 = undefined;
    const header = std.fmt.bufPrint(
        &header_buf,
        "perithek: {s} exited with status {d}\n",
        .{ header_agent, code },
    ) catch "perithek: agent exited with non-zero status\n";
    writeFdBestEffort(stderr_fd, header);
    for (0..tail.count) |i| {
        const sanitized = security.display.sanitizeUiText(allocator, tail.line(i)) catch null;
        defer if (sanitized) |s| allocator.free(s);
        const line = sanitized orelse continue;
        if (line.len == 0) continue;
        writeFdBestEffort(stderr_fd, line);
        writeFdBestEffort(stderr_fd, "\n");
    }
}

/// Derive the project-local sbxenv path from ordered env paths while skipping
/// any temporary `-a <agent>` overlay file appended at the end by `runCli`.
/// Keeps `DialogHost.env_paths` unchanged for `sbx env rm` / `sbx env run`.
pub fn resolveLocalSbxenvPath(env_paths: []const []const u8, overlay_path: ?[]const u8) []const u8 {
    var index = env_paths.len;
    while (index > 0) {
        index -= 1;
        if (overlay_path) |overlay| {
            if (std.mem.eql(u8, env_paths[index], overlay)) continue;
        }
        return env_paths[index];
    }
    return "./sbxenv.yaml";
}

/// Runtime handles passed to optional `DialogProvider` modal controllers.
pub const DialogHost = struct {
    allocator: std.mem.Allocator,
    backend: sandbox.backend.SbxBackend,
    worker: *sandbox.events.EventWorker,
    sandbox_name: []const u8,
    status_bar: *status_bar.StatusBarState,
    osc2: *osc2.Osc2Controller,
    menu_model: *menu.MenuModel,
    router: *router_mod.Router,
    approval_override: ?u32 = null,
    approval_override_generation: u64 = 0,
    approval_override_epoch: u64 = 0,
    /// PTY manager for hot sandbox recreation (`FLD-REC-001.I5..I6`).
    manager: ?*terminal.manager.Manager = null,
    /// Ordered env config paths for `sbx env rm` / `sbx env run` (`I7`).
    env_paths: []const []const u8 = &.{},
    cli_name: ?[]const u8 = null,
    sbxenv_name: ?[]const u8 = null,
    local_sbxenv_path: []const u8 = "./sbxenv.yaml",
    templates_dir: ?[]const u8 = null,
    /// Set by the recreation recovery `Exit (q)` path (`FLD-REC-001.E2`).
    exit_with_code: ?u8 = null,
    /// Enabled by the live session loop so dialog providers run slow backend
    /// operations asynchronously on a worker thread with animated loader feedback.
    async_jobs: bool = false,
    /// Current monotonic session timestamp in milliseconds (used for spinner frames).
    now_ms: u64 = 0,
    /// Set by a dialog provider tick when an async job completes so the session
    /// loop repaints immediately without waiting for the next poll timeout.
    needs_redraw: bool = false,
    /// True while an open dialog has an in-flight async job so poll timeout stays
    /// capped for smooth spinner animation.
    dialog_busy: bool = false,
    /// Runtime I/O handle and host config path used by the built-in Theme modal
    /// to persist `"theme"` atomically (`CFG-HST-001.I8`).
    io: ?std.Io = null,
    config_path: ?[]const u8 = null,

    /// Record a successful host-user approval response so stale worker
    /// summaries cannot restore the pre-response count before resync finishes.
    pub fn recordApprovalResponse(self: *DialogHost, open_approvals: usize) void {
        const clamped = clampU32(open_approvals);
        const sum = self.worker.summary();
        self.approval_override = clamped;
        self.approval_override_generation = sum.resync_generation;
        self.approval_override_epoch = sum.approval_epoch;
        self.status_bar.open_approvals = clamped;
        var counts = self.menu_model.counts;
        counts.open_approvals = clamped;
        self.menu_model.setCounts(counts);
        self.worker.requestResync(.reconnect);
    }

    /// Effective open-approval count for the live loop; holds the local
    /// response override until the worker's resync generation/epoch advances.
    pub fn effectiveOpenApprovals(self: *DialogHost, sum: sandbox.resync.Summary) u32 {
        if (self.approval_override) |override| {
            if (sum.resync_generation != self.approval_override_generation or
                sum.approval_epoch != self.approval_override_epoch)
            {
                self.approval_override = null;
                return clampU32(sum.open_approvals);
            }
            return override;
        }
        return clampU32(sum.open_approvals);
    }

    /// Apply one loop turn's worker counters to status bar, OSC 2 and menu badges.
    pub fn applyLiveCounters(self: *DialogHost, sum: sandbox.resync.Summary) void {
        const open = self.effectiveOpenApprovals(sum);
        const unread = clampU32(sum.unread_count);
        self.osc2.setCounters(open, sum.unread_count);
        self.status_bar.open_approvals = open;
        self.status_bar.unread_count = unread;
        var counts = self.menu_model.counts;
        counts.open_approvals = open;
        counts.unread_count = unread;
        self.menu_model.setCounts(counts);
    }

    /// Pull the worker's blocked network log snapshot into the `[n]` badge.
    pub fn refreshBlockedHosts(self: *DialogHost) bool {
        const items = self.worker.cloneNetworkLog(self.allocator) catch return false;
        defer sandbox.backend.freeItems(sandbox.backend.NetworkLogEntry, self.allocator, items);
        var blocked: u32 = 0;
        for (items) |entry| {
            if (entry.decision == .deny) blocked +|= 1;
        }
        var counts = self.menu_model.counts;
        counts.blocked_hosts = blocked;
        self.menu_model.setCounts(counts);
        return true;
    }
};

/// Optional vtable seam allowing the composition root to inject modal dialog
/// controllers (network approvals/network, S-06 secrets/folders) without
/// `tui` importing those higher-level modules.
/// @implements(NET-IN-001#94a69b9d)
pub const DialogProvider = struct {
    ctx: ?*anyopaque = null,
    vtable: *const VTable = &VTable{},

    /// Callback table; all entries are optional.
    pub const VTable = struct {
        open: ?*const fn (ctx: ?*anyopaque, host: *DialogHost, kind: focus.DialogKind) void = null,
        close: ?*const fn (ctx: ?*anyopaque, kind: focus.DialogKind) void = null,
        key: ?*const fn (ctx: ?*anyopaque, host: *DialogHost, kind: focus.DialogKind, key: vaxis.Key) void = null,
        paste: ?*const fn (ctx: ?*anyopaque, host: *DialogHost, kind: focus.DialogKind, text: []const u8) void = null,
        event: ?*const fn (ctx: ?*anyopaque, host: *DialogHost, event: *const sandbox.backend.Event) void = null,
        draw: ?*const fn (ctx: ?*anyopaque, host: *DialogHost, win: vaxis.Window, kind: focus.DialogKind) bool = null,
        layer: ?*const fn (ctx: ?*anyopaque, kind: focus.DialogKind) focus.DialogLayer = null,
        escapeSublayer: ?*const fn (ctx: ?*anyopaque, host: *DialogHost, kind: focus.DialogKind) void = null,
        notice: ?*const fn (ctx: ?*anyopaque, host: *DialogHost, note: router_mod.Notice) void = null,
        tick: ?*const fn (ctx: ?*anyopaque, host: *DialogHost) void = null,
        shutdown: ?*const fn (ctx: ?*anyopaque) void = null,
    };
};

/// Session runner vtable entry wired into `terminal.cli.SessionRunner`.
pub fn runner() terminal.cli.SessionRunner {
    return .{ .ctx = null, .vtable = &runner_vtable };
}

/// Session runner wired with a composition-root dialog provider.
/// The caller keeps `provider` alive until the runner completes.
pub fn runnerWithProvider(provider: *const DialogProvider) terminal.cli.SessionRunner {
    return .{ .ctx = @constCast(provider), .vtable = &runner_vtable };
}

fn runnerRun(ctx: ?*anyopaque, allocator: std.mem.Allocator, request: terminal.cli.SessionRequest) u8 {
    const provider: ?*const DialogProvider = if (ctx) |ptr| @ptrCast(@alignCast(ptr)) else null;
    return runWithProvider(allocator, request, provider);
}

const runner_vtable = terminal.cli.SessionRunner.VTable{ .run = runnerRun };

const LoopError = error{ OutOfMemory, Failed };

const SessionResult = struct {
    exit_code: u8 = 0,
    agent_failed: bool = false,
    agent_name: []const u8 = "",
};

const TermDims = struct { rows: u16, cols: u16 };

fn queryTermSize(fd: c_int, fallback_rows: u16, fallback_cols: u16) TermDims {
    var ws: std.posix.winsize = undefined;
    const ReqType = switch (builtin.os.tag) {
        .driverkit, .ios, .maccatalyst, .macos, .tvos, .visionos, .watchos => c_ulong,
        else => c_int,
    };
    const req: ReqType = @intCast(std.c.T.IOCGWINSZ);
    if (std.c.ioctl(fd, req, &ws) == 0 and ws.row > 0 and ws.col > 0) {
        return .{ .rows = ws.row, .cols = ws.col };
    }
    return .{ .rows = fallback_rows, .cols = fallback_cols };
}

fn mapRouterError(err: router_mod.Error) LoopError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Failed,
    };
}

const OscWriter = struct {
    fd: c_int,
    partial_retries: usize = 0,

    fn write(ctx: ?*anyopaque, bytes: []const u8) osc2.WriteError!void {
        const self: *OscWriter = @ptrCast(@alignCast(ctx.?));
        return self.writeBytes(bytes);
    }

    const RawWriteFn = *const fn (fd: c_int, ctx: ?*anyopaque, bytes: []const u8) isize;

    fn rawWriteFd(fd: c_int, _: ?*anyopaque, bytes: []const u8) isize {
        return std.c.write(fd, bytes.ptr, bytes.len);
    }

    fn writeBytes(self: *OscWriter, bytes: []const u8) osc2.WriteError!void {
        return self.writeBytesWith(bytes, null, rawWriteFd);
    }

    fn writeBytesWith(self: *OscWriter, bytes: []const u8, ctx: ?*anyopaque, raw: RawWriteFn) osc2.WriteError!void {
        if (self.fd < 0) return error.WriteFailed;
        var offset: usize = 0;
        var attempt: usize = 0;
        while (offset < bytes.len) {
            const rc = raw(self.fd, ctx, bytes[offset..]);
            if (rc > 0) {
                offset += @intCast(rc);
                attempt = 0;
                continue;
            }
            if (rc == 0) return error.WriteFailed;
            const err = std.posix.errno(rc);
            if (err == .INTR) continue;
            if (err == .AGAIN) {
                if (offset == 0) return error.WouldBlock;
                // Never leave a partially written OSC 2 prefix on the terminal:
                // finish the in-flight sequence before returning so subsequent
                // vaxis frames cannot be glued onto an unterminated escape.
                self.partial_retries += 1;
                attempt += 1;
                sleepMs(writeBackoffMs(attempt));
                continue;
            }
            return error.WriteFailed;
        }
    }

    fn port(self: *OscWriter) osc2.Writer {
        return .{ .ctx = self, .writeFn = write };
    }
};

/// Session overlay controller bridging router dialog events to a `DialogProvider`.
pub const OverlayState = struct {
    worker: *sandbox.events.EventWorker,
    osc2_ctl: *osc2.Osc2Controller,
    provider: ?*const DialogProvider = null,
    dialog_host: ?*DialogHost = null,
    menu_open: bool = false,
    toast_stack: ?*toast.ToastStack = null,
    bar_renderer: ?*status_bar.StatusBarRenderer = null,
    /// Worker resync generation observed when recreation started; startup
    /// resync completion waits for a strictly newer generation.
    recreation_base_generation: ?u64 = null,
    /// Configured theme id for `auto` live scheme tracking (`TUI-THM-001.I2`).
    configured_theme: tokens.ThemeId = .auto,
    /// Latest detected terminal/system appearance for `auto` resolution.
    detected_scheme: tokens.ColorScheme = .dark,
    /// Built-in `[t]` Theme modal controller, owned while open.
    theme_dialog: ?theme_dialog.ThemeDialog = null,
    /// Built-in `[c]` Settings modal controller, owned while open.
    settings_dialog: ?settings_dialog.SettingsDialog = null,

    /// Release built-in modal state (safe to call once at session teardown).
    pub fn deinit(self: *OverlayState) void {
        if (self.theme_dialog) |*dialog| dialog.deinit();
        self.theme_dialog = null;
        if (self.settings_dialog) |*dialog| dialog.deinit();
        self.settings_dialog = null;
    }

    fn ensureThemeDialog(self: *OverlayState, host: *DialogHost) void {
        if (self.theme_dialog != null) return;
        self.theme_dialog = theme_dialog.ThemeDialog.init(
            host.allocator,
            host.io,
            host.config_path,
            self.configured_theme,
            self.detected_scheme,
        );
    }

    fn ensureSettingsDialog(self: *OverlayState, host: *DialogHost) void {
        if (self.settings_dialog != null) return;
        const bindings = host.router.shortcuts();
        const size_percent = if (host.manager) |mgr|
            mgr.options.split_size_percent
        else
            config.config.default_split_size_percent;
        self.settings_dialog = settings_dialog.SettingsDialog.init(
            host.allocator,
            host.io,
            host.config_path,
            .{
                .split_position = host.router.splitPosition(),
                .split_size_percent = size_percent,
                .host_shortcut = bindings.host_shortcut,
                .guest_shortcut = bindings.guest_shortcut,
                .split_shortcut = bindings.split_shortcut,
                .focus_up_shortcut = bindings.focus_up_shortcut,
                .focus_down_shortcut = bindings.focus_down_shortcut,
                .focus_left_shortcut = bindings.focus_left_shortcut,
                .focus_right_shortcut = bindings.focus_right_shortcut,
            },
        );
    }

    fn applyLiveSettings(host: *DialogHost, draft: settings_dialog.Draft) void {
        host.router.updateSettings(.{
            .host_shortcut = draft.host_shortcut,
            .guest_shortcut = draft.guest_shortcut,
            .split_shortcut = draft.split_shortcut,
            .focus_up_shortcut = draft.focus_up_shortcut,
            .focus_down_shortcut = draft.focus_down_shortcut,
            .focus_left_shortcut = draft.focus_left_shortcut,
            .focus_right_shortcut = draft.focus_right_shortcut,
        }, draft.split_position) catch |log_err| security.log.warn("failed to apply live shortcut settings", log_err);
        if (host.manager) |mgr| {
            mgr.setSplitSettings(draft.split_position, draft.split_size_percent) catch |log_err| security.log.warn("failed to apply split settings", log_err);
        }
        host.status_bar.host_shortcut = draft.host_shortcut;
        host.status_bar.guest_shortcut = draft.guest_shortcut;
        host.status_bar.split_shortcut = draft.split_shortcut;
    }

    fn applyDetectedScheme(self: *OverlayState, scheme: tokens.ColorScheme) void {
        self.detected_scheme = scheme;
        if (self.theme_dialog) |*dialog| {
            dialog.detected_scheme = scheme;
            if (dialog.selectedId() == .auto) tokens.setActiveThemeId(.auto, scheme);
        } else if (self.configured_theme == .auto) {
            tokens.setActiveThemeId(.auto, scheme);
        }
    }

    fn colorScheme(ctx: ?*anyopaque, scheme: vaxis.Color.Scheme) void {
        const self: *OverlayState = @ptrCast(@alignCast(ctx.?));
        self.applyDetectedScheme(switch (scheme) {
            .dark => .dark,
            .light => .light,
        });
    }

    fn colorReport(ctx: ?*anyopaque, report: vaxis.Color.Report) void {
        const self: *OverlayState = @ptrCast(@alignCast(ctx.?));
        switch (report.kind) {
            .bg => self.applyDetectedScheme(tokens.detectFromOsc11Rgb(
                report.value[0],
                report.value[1],
                report.value[2],
            )),
            else => {},
        }
    }

    /// Draw the built-in Theme modal; returns true when this state handled it.
    pub fn drawThemeDialog(
        self: *OverlayState,
        host: *DialogHost,
        win: vaxis.Window,
        kind: focus.DialogKind,
    ) bool {
        if (kind != .theme) return false;
        self.ensureThemeDialog(host);
        if (self.theme_dialog) |*dialog| {
            dialog.drawIntoWindow(win) catch |log_err| security.log.warn("failed to draw theme dialog", log_err);
            return true;
        }
        return false;
    }

    /// Draw the built-in Settings modal; returns true when this state handled it.
    pub fn drawSettingsDialog(
        self: *OverlayState,
        host: *DialogHost,
        win: vaxis.Window,
        kind: focus.DialogKind,
    ) bool {
        if (kind != .settings) return false;
        self.ensureSettingsDialog(host);
        if (self.settings_dialog) |*dialog| {
            dialog.drawIntoWindow(win) catch |log_err| security.log.warn("failed to draw settings dialog", log_err);
            return true;
        }
        return false;
    }

    /// Build the `Router` overlay sink backed by this state.
    pub fn sink(self: *OverlayState) router_mod.OverlaySink {
        return .{ .ctx = self, .vtable = &overlay_vtable };
    }

    fn dialogLayer(ctx: ?*anyopaque, kind: focus.DialogKind) ?focus.DialogLayer {
        const self: *OverlayState = @ptrCast(@alignCast(ctx.?));
        if (kind == .theme) return null;
        if (kind == .settings) {
            if (self.settings_dialog) |*dialog| {
                return if (dialog.isRecording()) .sub_form else .root;
            }
            return .root;
        }
        const provider = self.provider orelse return null;
        const get_layer = provider.vtable.layer orelse return null;
        return get_layer(provider.ctx, kind);
    }

    fn syncDialogLayer(self: *OverlayState) void {
        const host = self.dialog_host orelse return;
        if (host.router.currentFocus() != .dialog) return;
        const dlg = host.router.focus.dialog orelse return;
        if (dlg.kind == .theme) return;
        if (dlg.kind == .settings) {
            if (dlg.layer == .recreating or dlg.layer == .recovery_error) return;
            const desired: focus.DialogLayer = if (self.settings_dialog) |*dialog|
                (if (dialog.isRecording()) .sub_form else .root)
            else
                .root;
            host.router.focus.dialog.?.layer = desired;
            return;
        }
        const provider = self.provider orelse return;
        const get_layer = provider.vtable.layer orelse return;
        const desired = get_layer(provider.ctx, dlg.kind);
        if (desired == dlg.layer) return;
        switch (desired) {
            .sub_form => {
                if (dlg.layer == .root) {
                    host.router.enterSubForm() catch |log_err| security.log.warn("failed to change dialog layer", log_err);
                } else if (dlg.layer == .nested) {
                    host.router.focus.dialog.?.layer = .sub_form;
                }
            },
            .confirm => {
                if (dlg.layer == .root or dlg.layer == .sub_form) {
                    host.router.enterConfirm() catch |log_err| security.log.warn("failed to change dialog layer", log_err);
                } else if (dlg.layer == .nested) {
                    host.router.focus.dialog.?.layer = .confirm;
                }
            },
            .nested => {
                if (dlg.layer == .root or dlg.layer == .sub_form or dlg.layer == .confirm) {
                    host.router.focus.dialog.?.layer = .nested;
                }
            },
            .root => {
                if (dlg.layer == .sub_form or dlg.layer == .confirm or dlg.layer == .nested) {
                    host.router.focus.dialog.?.layer = .root;
                }
            },
            else => host.router.focus.dialog.?.layer = desired,
        }
    }

    fn dialogKey(ctx: ?*anyopaque, key: vaxis.Key) void {
        const self: *OverlayState = @ptrCast(@alignCast(ctx.?));
        const host = self.dialog_host orelse return;
        if (host.router.currentFocus() != .dialog) return;
        const kind = if (host.router.focus.dialog) |dlg| dlg.kind else return;
        if (kind == .theme) {
            self.ensureThemeDialog(host);
            if (self.theme_dialog) |*dialog| {
                dialog.handleVaxisKey(key, .host_user_key) catch |log_err| security.log.warn("failed to handle theme dialog key", log_err);
                if (dialog.close_requested) {
                    if (dialog.committed) self.configured_theme = dialog.selectedId();
                    host.router.closeDialog() catch |log_err| security.log.warn("failed to close theme dialog", log_err);
                }
            }
            return;
        }
        if (kind == .settings) {
            self.ensureSettingsDialog(host);
            if (self.settings_dialog) |*dialog| {
                dialog.handleVaxisKey(key, .host_user_key) catch |log_err| security.log.warn("failed to handle settings dialog key", log_err);
                if (dialog.takeChanged()) applyLiveSettings(host, dialog.currentDraft());
                self.syncDialogLayer();
                if (dialog.close_requested) {
                    host.router.closeDialog() catch |log_err| security.log.warn("failed to close settings dialog", log_err);
                }
            }
            return;
        }
        const provider = self.provider orelse return;
        const caller = provider.vtable.key orelse return;
        caller(provider.ctx, host, kind, key);
        self.syncDialogLayer();
    }

    fn dialogPaste(ctx: ?*anyopaque, text: []const u8) void {
        const self: *OverlayState = @ptrCast(@alignCast(ctx.?));
        const host = self.dialog_host orelse return;
        if (host.router.currentFocus() != .dialog) return;
        const kind = if (host.router.focus.dialog) |dlg| dlg.kind else return;
        if (kind == .theme or kind == .settings) return;
        const provider = self.provider orelse return;
        const caller = provider.vtable.paste orelse return;
        caller(provider.ctx, host, kind, text);
    }

    fn overlayMouse(_: ?*anyopaque, _: focus.Focus, _: terminal.vt.MouseEvent) void {}

    fn hostHitTest(ctx: ?*anyopaque, col: u16, row: u16) bool {
        const self: *OverlayState = @ptrCast(@alignCast(ctx.?));
        if (self.toast_stack) |stack| {
            if (stack.hitTest(col, row)) return true;
        }
        if (self.bar_renderer) |bar| {
            if (bar.hitTestApprovalsOrUnread(col, row)) return true;
        }
        return false;
    }

    fn notice(ctx: ?*anyopaque, note: router_mod.Notice) void {
        const self: *OverlayState = @ptrCast(@alignCast(ctx.?));
        self.handleNotice(note);
    }

    fn handleNotice(self: *OverlayState, note: router_mod.Notice) void {
        switch (note.kind) {
            .dialog_opened => {
                if (note.dialog_kind) |kind| {
                    if (kind == .approvals) {
                        if (self.toast_stack) |stack| stack.clearBlockedOnApprovalsOpen();
                        self.worker.setDialogOpen(true);
                        self.worker.clearUnread();
                        self.osc2_ctl.enterApprovalsDialog() catch |log_err| security.log.warn("failed to update window title", log_err);
                    }
                    if (kind == .theme) {
                        if (self.dialog_host) |host| self.ensureThemeDialog(host);
                        return;
                    }
                    if (kind == .settings) {
                        if (self.dialog_host) |host| self.ensureSettingsDialog(host);
                        return;
                    }
                    if (self.provider) |provider| {
                        if (self.dialog_host) |host| {
                            if (provider.vtable.open) |open_fn| open_fn(provider.ctx, host, kind);
                        }
                    }
                }
            },
            .dialog_closed => {
                if (note.dialog_kind) |kind| {
                    if (kind == .approvals) {
                        self.worker.setDialogOpen(false);
                        self.osc2_ctl.leaveApprovalsDialog();
                    }
                    if (kind == .theme) {
                        if (self.theme_dialog) |*dialog| {
                            if (dialog.committed) {
                                self.configured_theme = dialog.selectedId();
                            } else {
                                dialog.cancel();
                                if (self.configured_theme == .auto) {
                                    tokens.setActiveThemeId(.auto, self.detected_scheme);
                                }
                            }
                            dialog.deinit();
                            self.theme_dialog = null;
                        }
                        return;
                    }
                    if (kind == .settings) {
                        if (self.settings_dialog) |*dialog| {
                            if (!dialog.committed) {
                                dialog.cancel();
                                if (self.dialog_host) |host| applyLiveSettings(host, dialog.currentDraft());
                            }
                            dialog.deinit();
                            self.settings_dialog = null;
                        }
                        return;
                    }
                    if (self.provider) |provider| {
                        if (provider.vtable.close) |close_fn| close_fn(provider.ctx, kind);
                    }
                }
            },
            .sub_overlay_cancelled => {
                if (note.dialog_kind) |kind| {
                    if (kind == .settings) {
                        if (self.settings_dialog) |*dialog| {
                            if (dialog.isRecording()) {
                                dialog.handleKey(.escape, .host_user_key) catch |log_err| security.log.warn("failed to handle settings escape", log_err);
                                if (dialog.takeChanged()) {
                                    if (self.dialog_host) |host| applyLiveSettings(host, dialog.currentDraft());
                                }
                            }
                        }
                        return;
                    }
                    if (self.provider) |provider| {
                        if (self.dialog_host) |host| {
                            if (provider.vtable.escapeSublayer) |escape_fn| escape_fn(provider.ctx, host, kind);
                        }
                    }
                }
            },
            .recreation_started => {
                self.recreation_base_generation = self.worker.summary().resync_generation;
                if (self.toast_stack) |stack| stack.clearAll();
                self.osc2_ctl.resetForRecreation();
                if (self.provider) |provider| {
                    if (provider.vtable.notice) |notice_fn| {
                        if (self.dialog_host) |host| notice_fn(provider.ctx, host, note);
                    }
                }
            },
            .recreation_retry, .recreation_failed, .recreation_finished => {
                if (self.provider) |provider| {
                    if (provider.vtable.notice) |notice_fn| {
                        if (self.dialog_host) |host| notice_fn(provider.ctx, host, note);
                    }
                }
            },
            .exit_nonzero => {
                if (self.dialog_host) |host| host.exit_with_code = 1;
                if (self.provider) |provider| {
                    if (provider.vtable.notice) |notice_fn| {
                        if (self.dialog_host) |host| notice_fn(provider.ctx, host, note);
                    }
                }
            },
            else => {},
        }
    }

    const overlay_vtable = router_mod.OverlaySink.VTable{
        .dialogKey = dialogKey,
        .dialogPaste = dialogPaste,
        .overlayMouse = overlayMouse,
        .notice = notice,
        .hostHitTest = hostHitTest,
        .colorScheme = colorScheme,
        .colorReport = colorReport,
        .dialogLayer = dialogLayer,
    };
};

const SessionTerminal = struct {
    allocator: std.mem.Allocator,
    mgr: *terminal.manager.Manager,
    inner: router_mod.TerminalPort,
    tail: *ExitTail,
    tail_captured: *bool,

    fn port(self: *SessionTerminal) router_mod.TerminalPort {
        return .{ .ctx = self, .vtable = &session_terminal_vtable };
    }

    fn captureAgentExitIfNeeded(self: *SessionTerminal) void {
        if (self.tail_captured.*) return;
        const handle = self.mgr.agentHandle() orelse return;
        const info = handle.pollExit() orelse return;
        if (info.code == 0) return;
        if (self.mgr.agentVt()) |vt_state| {
            captureExitTail(self.allocator, vt_state, self.tail) catch |log_err| security.log.warn("failed to capture agent exit tail", log_err);
            self.tail_captured.* = true;
        }
    }

    fn writeInput(ctx: ?*anyopaque, bytes: []const u8) router_mod.PortError!void {
        const self: *SessionTerminal = @ptrCast(@alignCast(ctx.?));
        return self.inner.vtable.writeInput(self.inner.ctx, bytes);
    }

    fn writePaste(ctx: ?*anyopaque, text: []const u8) router_mod.PortError!void {
        const self: *SessionTerminal = @ptrCast(@alignCast(ctx.?));
        return self.inner.vtable.writePaste(self.inner.ctx, text);
    }

    fn mouse(ctx: ?*anyopaque, event: router_mod.PtyMouseEvent) router_mod.PortError!router_mod.MouseResult {
        const self: *SessionTerminal = @ptrCast(@alignCast(ctx.?));
        return self.inner.vtable.mouse(self.inner.ctx, event);
    }

    fn scrollShortcut(ctx: ?*anyopaque, key: router_mod.ScrollKey, shift: bool) bool {
        const self: *SessionTerminal = @ptrCast(@alignCast(ctx.?));
        return self.inner.vtable.scrollShortcut(self.inner.ctx, key, shift);
    }

    fn toggleGuest(ctx: ?*anyopaque) router_mod.PortError!void {
        const self: *SessionTerminal = @ptrCast(@alignCast(ctx.?));
        return self.inner.vtable.toggleGuest(self.inner.ctx);
    }

    fn toggleSplit(ctx: ?*anyopaque) router_mod.PortError!void {
        const self: *SessionTerminal = @ptrCast(@alignCast(ctx.?));
        return self.inner.vtable.toggleSplit(self.inner.ctx);
    }

    fn splitVisible(ctx: ?*anyopaque) bool {
        const self: *SessionTerminal = @ptrCast(@alignCast(ctx.?));
        return self.inner.vtable.splitVisible(self.inner.ctx);
    }

    fn syncFocus(ctx: ?*anyopaque, view: router_mod.FocusStateView) router_mod.PortError!void {
        const self: *SessionTerminal = @ptrCast(@alignCast(ctx.?));
        return self.inner.vtable.syncFocus(self.inner.ctx, view);
    }

    fn pollLifecycle(ctx: ?*anyopaque) router_mod.PortError!router_mod.LifecycleResult {
        const self: *SessionTerminal = @ptrCast(@alignCast(ctx.?));
        // Capture the drained agent VT tail before Manager.tick() can reap and
        // destroy the PtyHandle on any exit path (including feedHostBytes ->
        // write failure -> pollLifecycle).
        self.captureAgentExitIfNeeded();
        return self.inner.vtable.pollLifecycle(self.inner.ctx);
    }

    fn hasVm(ctx: ?*anyopaque) bool {
        const self: *SessionTerminal = @ptrCast(@alignCast(ctx.?));
        return self.inner.vtable.hasVm(self.inner.ctx);
    }

    fn hasAgent(ctx: ?*anyopaque) bool {
        const self: *SessionTerminal = @ptrCast(@alignCast(ctx.?));
        return self.inner.vtable.hasAgent(self.inner.ctx);
    }

    const session_terminal_vtable = router_mod.TerminalPort.VTable{
        .writeInput = writeInput,
        .writePaste = writePaste,
        .mouse = mouse,
        .scrollShortcut = scrollShortcut,
        .toggleGuest = toggleGuest,
        .toggleSplit = toggleSplit,
        .splitVisible = splitVisible,
        .syncFocus = syncFocus,
        .pollLifecycle = pollLifecycle,
        .hasVm = hasVm,
        .hasAgent = hasAgent,
    };
};

const ascii_session: [95][1]u8 = blk: {
    var table: [95][1]u8 = undefined;
    for (0..95) |i| table[i][0] = @intCast(32 + i);
    break :blk table;
};

fn staticAscii(byte: u8) []const u8 {
    if (byte >= 32 and byte < 127) return ascii_session[byte - 32][0..];
    return " ";
}

fn drawDialogPlaceholder(root_win: vaxis.Window, layout: menu.ChromeLayout, focus_mode: focus.Focus) void {
    if (focus_mode != .dialog) return;
    const box = layout.dialog_box orelse return;
    if (box.width < 2 or box.height < 2) return;
    const child = root_win.child(.{
        .x_off = @intCast(box.x),
        .y_off = @intCast(box.y),
        .width = box.width,
        .height = box.height,
    });
    const theme = tokens.activeTheme();
    const border_color = layout.dialog_border.toVaxis();
    const bg = theme.surface_panel.toVaxis();
    var row: u16 = 0;
    while (row < child.height) : (row += 1) {
        var col: u16 = 0;
        while (col < child.width) : (col += 1) {
            const is_border = row == 0 or row == child.height - 1 or col == 0 or col == child.width - 1;
            const glyph: []const u8 = if (is_border) (if (row == 0 or row == child.height - 1) staticAscii('-') else staticAscii('|')) else staticAscii(' ');
            child.writeCell(col, row, .{
                .char = .{ .grapheme = glyph, .width = 1 },
                .style = .{
                    .fg = if (is_border) border_color else theme.text_primary.toVaxis(),
                    .bg = bg,
                },
            });
        }
    }
    const title = "DIALOG  (Esc to close)";
    var col: u16 = 2;
    while (col < child.width - 1 and col - 2 < title.len) : (col += 1) {
        child.writeCell(col, 1, .{
            .char = .{ .grapheme = staticAscii(title[col - 2]), .width = 1 },
            .style = .{ .fg = theme.text_primary.toVaxis(), .bg = bg, .bold = true },
        });
    }
}

fn clampU32(value: anytype) u32 {
    if (value > std.math.maxInt(u32)) return std.math.maxInt(u32);
    return @intCast(value);
}

fn drawPausedNotice(win: vaxis.Window) void {
    win.clear();
    win.hideCursor();
    if (win.width == 0 or win.height == 0) return;
    const notice = terminal.viewport.notice_text;
    const count = @min(@as(usize, win.width), notice.len);
    for (0..count) |i| {
        win.writeCell(@intCast(i), 0, .{
            .char = .{ .grapheme = notice[i .. i + 1], .width = 1 },
            .style = .{ .bold = true },
        });
    }
}

fn displayVt(mgr: *terminal.manager.Manager, router: *router_mod.Router) ?*terminal.vt.VtState {
    return switch (router.currentFocus()) {
        .vm => mgr.vmVt(),
        .split => mgr.splitVt(),
        .agent => mgr.agentVt(),
        .menu, .dialog => switch (router.returnTarget()) {
            .vm => mgr.vmVt() orelse mgr.agentVt(),
            .split => mgr.splitVt() orelse mgr.agentVt(),
            .agent => mgr.agentVt() orelse mgr.vmVt(),
        },
    };
}

fn routerIsRecreating(router: *const router_mod.Router) bool {
    if (router.currentFocus() != .dialog) return false;
    const dlg = router.focus.dialog orelse return false;
    return dlg.layer == .recreating;
}

fn monotonicNowMs(io: std.Io) u64 {
    const ns = std.Io.Clock.now(.awake, io).nanoseconds;
    if (ns <= 0) return 0;
    return @intCast(@divTrunc(ns, std.time.ns_per_ms));
}

const max_seen_approvals: usize = 32;
const approval_id_cap: usize = 128;

const SeenApprovals = struct {
    ids: [max_seen_approvals][approval_id_cap]u8 = undefined,
    lens: [max_seen_approvals]usize = @splat(0),
    count: usize = 0,

    fn clear(self: *SeenApprovals) void {
        self.count = 0;
    }

    fn idAt(self: *const SeenApprovals, index: usize) []const u8 {
        return self.ids[index][0..self.lens[index]];
    }

    fn contains(self: *const SeenApprovals, id: []const u8) bool {
        for (0..self.count) |i| {
            if (std.mem.eql(u8, self.idAt(i), id)) return true;
        }
        return false;
    }

    fn add(self: *SeenApprovals, id: []const u8) void {
        if (self.contains(id)) return;
        var slot: usize = undefined;
        if (self.count < max_seen_approvals) {
            slot = self.count;
            self.count += 1;
        } else {
            var i: usize = 0;
            while (i + 1 < max_seen_approvals) : (i += 1) {
                self.ids[i] = self.ids[i + 1];
                self.lens[i] = self.lens[i + 1];
            }
            slot = max_seen_approvals - 1;
        }
        const n = @min(id.len, approval_id_cap);
        @memcpy(self.ids[slot][0..n], id[0..n]);
        self.lens[slot] = n;
    }

    fn removeAt(self: *SeenApprovals, index: usize) void {
        if (index >= self.count) return;
        var i = index;
        while (i + 1 < self.count) : (i += 1) {
            self.ids[i] = self.ids[i + 1];
            self.lens[i] = self.lens[i + 1];
        }
        self.count -= 1;
    }
};

fn approvalListContains(items: []const sandbox.backend.ApprovalRequest, id: []const u8) bool {
    for (items) |item| {
        if (std.mem.eql(u8, item.id, id)) return true;
    }
    return false;
}

fn isBlockedNetworkEvent(ev: *const sandbox.backend.Event) bool {
    if (std.mem.eql(u8, ev.event_type, "network.blocked")) return true;
    return std.mem.eql(u8, ev.event_type, "policy.network") and
        if (ev.action) |action| std.mem.eql(u8, action, "blocked") else false;
}

fn isApprovalClosedEvent(ev: *const sandbox.backend.Event) bool {
    if (std.mem.eql(u8, ev.event_type, "approval.resolved") or
        std.mem.eql(u8, ev.event_type, "approval.dismissed") or
        std.mem.eql(u8, ev.event_type, "approval.closed"))
    {
        return true;
    }
    return ringApprovalEvent(ev) and
        if (ev.action) |action|
            std.mem.eql(u8, action, "resolved") or std.mem.eql(u8, action, "dismissed") or std.mem.eql(u8, action, "closed")
        else
            false;
}

fn ringApprovalEvent(ev: *const sandbox.backend.Event) bool {
    return std.mem.eql(u8, ev.event_type, "policy.approval") or
        std.mem.eql(u8, ev.event_type, "approval.opened") or
        std.mem.eql(u8, ev.event_type, "approval.created");
}

const max_recreation_stdin_drains: usize = 16;

/// Drain queued host stdin bytes while recreation is active so Esc, Alt+H,
/// Ctrl+G, and other keys cannot leak into the replacement AGENT PTY.
fn drainRecreationStdin(router: *router_mod.Router, stdin_fd: c_int) LoopError!void {
    var drained: usize = 0;
    while (drained < max_recreation_stdin_drains) : (drained += 1) {
        var fds = [_]std.posix.pollfd{.{ .fd = stdin_fd, .events = std.posix.POLL.IN, .revents = 0 }};
        const ready = std.posix.poll(&fds, 0) catch return error.Failed;
        if (ready == 0) return;
        if ((fds[0].revents & (std.posix.POLL.IN | std.posix.POLL.HUP | std.posix.POLL.ERR | std.posix.POLL.NVAL)) == 0) return;
        var in_buf: [4096]u8 = undefined;
        const rc = std.c.read(stdin_fd, &in_buf, in_buf.len);
        if (rc > 0) {
            if (router.feedHostBytes(in_buf[0..@intCast(rc)])) |_| {} else |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {},
            }
            continue;
        } else if (rc == 0) {
            return;
        } else {
            const err = std.posix.errno(rc);
            if (err == .INTR) continue;
            if (err == .AGAIN) return;
            return error.Failed;
        }
    }
}

/// Applies declarative `.perithek.yaml` policies only after `mgr.startup()` has
/// spawned/created a fresh sandbox (`FLD-POL-001.I6`).
fn syncFreshSandboxPolicies(request: terminal.cli.SessionRequest, allocator: std.mem.Allocator) void {
    if (!request.fresh_sandbox) return;
    const syncer = request.policy_syncer orelse return;
    const sync_local_path = if (request.local_path.len > 0)
        request.local_path
    else if (request.plan.snapshot.env_paths.len > 0)
        request.plan.snapshot.env_paths[request.plan.snapshot.env_paths.len - 1]
    else
        "./sbxenv.yaml";
    syncer.vtable.sync(syncer.ctx, allocator, .{
        .io = request.io,
        .backend = request.backend,
        .sandbox_name = request.plan.resolved_name.slice(),
        .local_path = sync_local_path,
        .templates_dir = request.host_config.templates_dir,
    });
}

fn runSessionLoop(
    allocator: std.mem.Allocator,
    request: terminal.cli.SessionRequest,
    sig_guard: *terminal.cli.SignalGuard,
    tail: *ExitTail,
    host_terminal: terminal.manager.HostTerminal,
    dialog_provider: ?*const DialogProvider,
) LoopError!SessionResult {
    const dims = queryTermSize(request.streams.stdin_fd, 24, 80);
    var result = SessionResult{};

    var mgr = terminal.manager.Manager.init(allocator, .{
        .context = request.plan.managerContext(request.command, request.workdir_basename, request.vm_shell),
        .rows = dims.rows,
        .cols = dims.cols,
        .spawner = request.spawner,
        .hooks = .{ .host_terminal = host_terminal },
        .stderr_fd = request.streams.stderr_fd,
        .split_position = request.host_config.split_position,
        .split_size_percent = request.host_config.split_size_percent,
    });
    defer mgr.deinit();

    var osc_writer = OscWriter{ .fd = request.streams.stdout_fd };
    var osc2_ctl = osc2.Osc2Controller.init(allocator, .{
        .agent = request.plan.resolved_agent,
        .sandbox = request.plan.resolved_name.slice(),
        .bell_alert = request.host_config.bell_alert,
        .writer = osc_writer.port(),
    }) catch return .{ .exit_code = 1 };
    defer {
        osc2_ctl.restoreTitle();
        osc2_ctl.deinit();
    }

    var vp = terminal.viewport.Viewport.init(allocator, dims.cols, dims.rows) catch return .{ .exit_code = 1 };
    defer vp.deinit();
    var splash_renderer = terminal.splash.SplashRenderer.init(allocator);
    defer splash_renderer.deinit();

    var fallback_env_map = std.process.Environ.Map.init(allocator);
    defer fallback_env_map.deinit();
    const env_map_ptr = request.env_map orelse &fallback_env_map;
    const configured_theme = tokens.ThemeId.parse(request.host_config.theme) orelse .auto;
    const initial_scheme = tokens.detectFromColorFgBg(env_map_ptr.get("COLORFGBG") orelse "");
    tokens.setActiveThemeId(configured_theme, initial_scheme);
    var vx = vaxis.Vaxis.init(request.io, allocator, env_map_ptr, .{}) catch return .{ .exit_code = 1 };
    vx.state.alt_screen = true;
    var vx_scratch = std.Io.Writer.Allocating.init(allocator);
    var frame_aw = std.Io.Writer.Allocating.init(allocator);
    defer {
        vx.deinit(allocator, &vx_scratch.writer);
        frame_aw.deinit();
        vx_scratch.deinit();
    }
    vx.resize(allocator, &frame_aw.writer, .{
        .rows = dims.rows,
        .cols = dims.cols,
        .x_pixel = 0,
        .y_pixel = 0,
    }) catch return .{ .exit_code = 1 };
    // Subscribe to Mode 2031 color-scheme updates and ask OSC 11 for the
    // terminal background as the initial auto light/dark fallback. Write via
    // `frame_aw` so `writeFrameAll` handles EAGAIN/EINTR, and unsubscribe Mode
    // 2031 on teardown so the host terminal never leaks reports after exit.
    vx.subscribeToColorSchemeUpdates(&frame_aw.writer) catch |log_err| security.log.warn("failed to subscribe to color scheme updates", log_err);
    vx.queryColor(&frame_aw.writer, .bg) catch |log_err| security.log.warn("failed to query terminal background color", log_err);
    defer if (vx.state.color_scheme_updates) {
        writeFdBestEffort(request.streams.stdout_fd, vaxis.ctlseqs.color_scheme_reset);
        vx.state.color_scheme_updates = false;
    };
    if (vp.layout.paused) {
        drawPausedNotice(vx.window());
    } else if (!mgr.agentHasOutput()) {
        const root_win = vx.window();
        const vp_win = root_win.child(.{ .height = @min(root_win.height, vp.layout.rows) });
        splash_renderer.draw(vp_win, request.plan.resolved_agent, request.plan.resolved_name.slice()) catch return .{ .exit_code = 1 };
    }
    vx.render(&frame_aw.writer) catch return .{ .exit_code = 1 };
    writeFrameAll(request.streams.stdout_fd, frame_aw.written()) catch |err| switch (err) {
        error.WouldBlock => {},
        error.WriteFailed => return .{ .exit_code = 1 },
    };
    frame_aw.writer.end = 0;

    // Draw the startup splash before spawning the agent PTY so the host sees
    // the logo immediately; `Manager.startup` still restores the host terminal
    // and reports stderr on failure (`TRM-PTY-001.E1`).
    mgr.startup() catch return .{ .exit_code = 1 };
    syncFreshSandboxPolicies(request, allocator);

    const worker = sandbox.events.EventWorker.start(allocator, request.backend, .{
        .sandbox_name = request.plan.resolved_name.slice(),
        .io = request.io,
    }) catch return .{ .exit_code = 1 };
    defer {
        worker.stopAndJoin();
        worker.deinit();
    }

    var overlay_state = OverlayState{
        .worker = worker,
        .osc2_ctl = &osc2_ctl,
        .provider = dialog_provider,
        .configured_theme = configured_theme,
        .detected_scheme = initial_scheme,
    };
    defer overlay_state.deinit();
    var agent_exit_tail_captured = false;
    var session_terminal = SessionTerminal{
        .allocator = allocator,
        .mgr = &mgr,
        .inner = router_mod.TerminalPort.fromManager(&mgr),
        .tail = tail,
        .tail_captured = &agent_exit_tail_captured,
    };
    var router = router_mod.Router.init(allocator, .{
        .host_shortcut = request.host_config.host_shortcut,
        .guest_shortcut = request.host_config.guest_shortcut,
        .split_shortcut = request.host_config.split_shortcut,
        .focus_up_shortcut = request.host_config.focus_up_shortcut,
        .focus_down_shortcut = request.host_config.focus_down_shortcut,
        .focus_left_shortcut = request.host_config.focus_left_shortcut,
        .focus_right_shortcut = request.host_config.focus_right_shortcut,
        .split_position = request.host_config.split_position,
        .terminal = session_terminal.port(),
        .overlay = overlay_state.sink(),
    }) catch |err| return mapRouterError(err);
    defer router.deinit();
    var bar_renderer = status_bar.StatusBarRenderer.init(allocator);
    defer bar_renderer.deinit();
    var toast_stack = toast.ToastStack.init(allocator);
    defer toast_stack.deinit();
    overlay_state.toast_stack = &toast_stack;
    overlay_state.bar_renderer = &bar_renderer;

    var bar_state = status_bar.StatusBarState{
        .sandbox_name = request.plan.resolved_name.slice(),
        .agent_name = request.plan.resolved_agent,
        .template_name = null,
        .host_shortcut = request.host_config.host_shortcut,
        .guest_shortcut = request.host_config.guest_shortcut,
        .split_shortcut = request.host_config.split_shortcut,
    };
    const local_sbxenv_path = resolveLocalSbxenvPath(
        request.plan.snapshot.env_paths,
        request.plan.overlay_path,
    );
    var dialog_host = DialogHost{
        .allocator = allocator,
        .backend = request.backend,
        .worker = worker,
        .sandbox_name = request.plan.resolved_name.slice(),
        .status_bar = &bar_state,
        .osc2 = &osc2_ctl,
        .menu_model = &router.menu_model,
        .router = &router,
        .manager = &mgr,
        .env_paths = request.plan.snapshot.env_paths,
        .cli_name = request.command.cli_name,
        .sbxenv_name = request.plan.snapshot.name,
        .local_sbxenv_path = local_sbxenv_path,
        .templates_dir = request.host_config.templates_dir,
        .async_jobs = true,
        .now_ms = monotonicNowMs(request.io),
        .io = request.io,
        .config_path = request.host_config.config_path,
    };
    overlay_state.dialog_host = &dialog_host;
    // Guarantee any in-flight dialog worker threads join cleanly before
    // `worker`, `mgr`, or `request.backend` leave scope.
    defer if (dialog_provider) |provider| {
        if (provider.vtable.shutdown) |shutdown_fn| shutdown_fn(provider.ctx);
    };

    var stats_poller = VmStatsPoller.init(allocator, request.backend, request.plan.resolved_name.slice());
    defer stats_poller.deinit();
    var last_approval_epoch: u64 = 0;
    var last_network_log_generation: u64 = 0;
    var last_offline: ?bool = null;
    var seen_approvals = SeenApprovals{};
    var iterations: usize = 0;

    while (true) {
        if (request.loop_budget) |budget| {
            if (iterations >= budget) return .{ .exit_code = 1 };
        }
        iterations += 1;

        var fds = [_]std.posix.pollfd{
            .{ .fd = request.streams.stdin_fd, .events = std.posix.POLL.IN, .revents = 0 },
            .{ .fd = sig_guard.readFd(), .events = std.posix.POLL.IN, .revents = 0 },
        };
        const poll_timeout_ms: i32 = if (routerIsRecreating(&router) or dialog_host.needs_redraw)
            0
        else if (dialog_host.dialog_busy)
            @min(request.poll_timeout_ms, 50)
        else
            request.poll_timeout_ms;
        dialog_host.needs_redraw = false;
        dialog_host.dialog_busy = false;
        _ = std.posix.poll(&fds, poll_timeout_ms) catch return error.Failed;

        if (sig_guard.pendingSignal()) |sig| {
            const info = mgr.handleSignal(sig);
            result.exit_code = info.exitCode();
            return result;
        }

        if (sig_guard.takeResizePending()) {
            const new_dims = queryTermSize(request.streams.stdin_fd, mgr.options.rows, mgr.options.cols);
            mgr.resize(new_dims.rows, new_dims.cols) catch return error.Failed;
            vp.resize(new_dims.cols, new_dims.rows) catch return error.Failed;
            vx.resize(allocator, &frame_aw.writer, .{
                .rows = new_dims.rows,
                .cols = new_dims.cols,
                .x_pixel = 0,
                .y_pixel = 0,
            }) catch return error.Failed;
            vx.render(&frame_aw.writer) catch return error.Failed;
            writeFrameAll(request.streams.stdout_fd, frame_aw.written()) catch |err| switch (err) {
                error.WouldBlock => {},
                error.WriteFailed => return error.Failed,
            };
            frame_aw.writer.end = 0;
        }

        // Capture an already-exited agent's tail before host input can trigger
        // a lifecycle poll that reaps and destroys the PTY handle.
        session_terminal.captureAgentExitIfNeeded();

        if ((fds[0].revents & (std.posix.POLL.IN | std.posix.POLL.HUP | std.posix.POLL.ERR)) != 0) {
            var in_buf: [4096]u8 = undefined;
            const rc = std.c.read(request.streams.stdin_fd, &in_buf, in_buf.len);
            if (rc > 0) {
                if (router.feedHostBytes(in_buf[0..@intCast(rc)])) |_| {} else |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {},
                }
                flushSelectionClipboard(allocator, &vx, &router, &frame_aw, request.streams.stdout_fd);
            } else if (rc == 0) {
                result.exit_code = 0;
                return result;
            } else {
                const err = std.posix.errno(rc);
                if (err != .INTR and err != .AGAIN) return error.Failed;
            }
        }

        if (routerIsRecreating(&router)) {
            try drainRecreationStdin(&router, request.streams.stdin_fd);
        }
        router.pollTick() catch |err| return mapRouterError(err);
        if (dialog_host.exit_with_code) |code| {
            worker.stopAndJoin();
            mgr.shutdownForExit();
            result.exit_code = code;
            return result;
        }
        if (router.exitRequested()) {
            result.exit_code = router.exitCode();
            if (result.exit_code != 0) {
                result.agent_failed = true;
                result.agent_name = request.plan.resolved_agent;
                if (!agent_exit_tail_captured) tail.* = .{};
            }
            return result;
        }

        const sum = worker.summary();
        const now_ms = monotonicNowMs(request.io);
        dialog_host.now_ms = now_ms;
        if (!osc2_ctl.startupComplete()) {
            const startup_ready = sum.initialized and if (overlay_state.recreation_base_generation) |base|
                sum.resync_generation > base
            else
                sum.resync_generation > 0;
            if (startup_ready) {
                if (worker.cloneApprovals(allocator)) |items| {
                    defer sandbox.backend.freeItems(sandbox.backend.ApprovalRequest, allocator, items);
                    osc2_ctl.completeStartupResync(items) catch |log_err| security.log.warn("failed to update window title after startup resync", log_err);
                    last_approval_epoch = sum.approval_epoch;
                    seen_approvals.clear();
                    for (items) |item| seen_approvals.add(item.id);
                    overlay_state.recreation_base_generation = null;
                } else |_| {}
            }
        } else if (sum.approval_epoch != last_approval_epoch) {
            if (worker.cloneApprovals(allocator)) |items| {
                defer sandbox.backend.freeItems(sandbox.backend.ApprovalRequest, allocator, items);
                for (items) |item| {
                    if (!seen_approvals.contains(item.id)) {
                        toast_stack.pushApproval(item.id, item.title);
                        seen_approvals.add(item.id);
                    }
                }
                var seen_i: usize = 0;
                while (seen_i < seen_approvals.count) {
                    const sid = seen_approvals.idAt(seen_i);
                    if (!approvalListContains(items, sid)) {
                        toast_stack.resolveApproval(sid);
                        seen_approvals.removeAt(seen_i);
                        continue;
                    }
                    seen_i += 1;
                }
                osc2_ctl.observeApprovals(items) catch |log_err| security.log.warn("failed to update window title for approvals", log_err);
                last_approval_epoch = sum.approval_epoch;
            } else |_| {}
        }
        if (osc2_ctl.startupComplete()) {
            if (last_offline) |was_offline| {
                if (!was_offline and sum.offline) {
                    const detail = if (sum.offline_detail.len > 0)
                        sum.offline_detail
                    else if (sum.offline_label.len > 0)
                        sum.offline_label
                    else
                        "daemon unavailable";
                    var diag_buf: [256]u8 = undefined;
                    const diag = std.fmt.bufPrint(&diag_buf, "sandboxd offline: {s}", .{detail}) catch "sandboxd offline";
                    toast_stack.pushDiagnostic(diag, now_ms);
                }
            }
            last_offline = sum.offline;
        }
        if (sum.initialized and sum.resync_generation != last_network_log_generation) {
            if (dialog_host.refreshBlockedHosts()) last_network_log_generation = sum.resync_generation;
        }
        const live_toasts_enabled = osc2_ctl.startupComplete();
        _ = drainLiveEvents(worker, dialog_provider, &dialog_host, &toast_stack, now_ms, live_toasts_enabled);
        toast_stack.expire(now_ms);

        const mode = router.currentFocus();
        bar_state.focus = mode;
        bar_state.offline = sum.offline;
        bar_state.vm_stats = stats_poller.update(now_ms, sum.offline, routerIsRecreating(&router));
        dialog_host.applyLiveCounters(sum);
        var guest_label_buf: [config.shortcut.Chord.max_canonical_len]u8 = undefined;
        const guest_label = bar_state.guest_shortcut.canonical(&guest_label_buf);
        var host_label_buf: [config.shortcut.Chord.max_canonical_len]u8 = undefined;
        const host_label = bar_state.host_shortcut.canonical(&host_label_buf);
        router.menu_model.setContext(.{
            .sandbox_name = request.plan.resolved_name.slice(),
            .host_shortcut_label = host_label,
            .guest_shortcut_label = guest_label,
            .return_target = router.returnTarget(),
        });

        const root_win = vx.window();
        const vp_win = if (vp.layout.paused) root_win else root_win.child(.{ .height = @min(root_win.height, vp.layout.rows) });
        const agent_has_output = mgr.agentHasOutput();
        const vm_has_output = mgr.vmHasOutput();
        const split_visible = mgr.isSplitVisible();
        const split_has_output = mgr.splitHasOutput();
        const show_vm = (mode == .vm or ((mode == .menu or mode == .dialog) and router.returnTarget() == .vm)) and
            mgr.vmVt() != null;
        const return_from_split = (mode == .menu or mode == .dialog) and router.returnTarget() == .split;
        const split_focus: terminal.viewport.SplitFocus = if (mode == .split or return_from_split) .split else .agent;
        if (vp.layout.paused) {
            drawPausedNotice(vp_win);
        } else if (split_visible) {
            const position = mgr.options.split_position;
            const size = mgr.options.split_size_percent;
            const agent_splash: ?*terminal.splash.SplashRenderer = if (agent_has_output) null else &splash_renderer;
            const split_splash: ?*terminal.splash.SplashRenderer = if (split_has_output) null else &splash_renderer;
            const vm_splash: ?*terminal.splash.SplashRenderer = if (vm_has_output) null else &splash_renderer;
            if (show_vm) {
                vp.drawSplitWithFloatingVmFrameWithSplashForAgent(
                    vp_win,
                    mgr.agentVt(),
                    mgr.splitVt(),
                    mgr.vmVt(),
                    position,
                    size,
                    split_focus,
                    request.plan.resolved_agent,
                    request.plan.resolved_name.slice(),
                    guest_label,
                    agent_splash,
                    split_splash,
                    vm_splash,
                ) catch |err| return switch (err) {
                    error.OutOfMemory => error.OutOfMemory,
                    else => error.Failed,
                };
            } else {
                vp.drawSplitFrameWithSplashForAgent(
                    vp_win,
                    mgr.agentVt(),
                    mgr.splitVt(),
                    position,
                    size,
                    split_focus,
                    request.plan.resolved_agent,
                    request.plan.resolved_name.slice(),
                    agent_splash,
                    split_splash,
                ) catch |err| return switch (err) {
                    error.OutOfMemory => error.OutOfMemory,
                    else => error.Failed,
                };
            }
        } else if (show_vm) {
            vp.drawFloatingVmFrameWithSplash(
                vp_win,
                mgr.agentVt(),
                mgr.vmVt(),
                request.plan.resolved_name.slice(),
                guest_label,
                if (vm_has_output) null else &splash_renderer,
            ) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                else => error.Failed,
            };
        } else if (!agent_has_output) {
            splash_renderer.draw(vp_win, request.plan.resolved_agent, request.plan.resolved_name.slice()) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
            };
        } else if (displayVt(&mgr, &router)) |vt_state| {
            vp.drawIntoWindow(vp_win, vt_state) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                else => error.Failed,
            };
        } else {
            root_win.clear();
        }

        if (mode == .menu) {
            router.menu_model.drawAt(allocator, root_win, mode) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
            };
        }
        if (mode == .dialog) {
            const layout = router.chromeLayout(root_win.width, root_win.height);
            var drew = false;
            if (layout.dialog_box) |box| {
                if (box.width >= 2 and box.height >= 2) {
                    const child = root_win.child(.{
                        .x_off = @intCast(box.x),
                        .y_off = @intCast(box.y),
                        .width = box.width,
                        .height = box.height,
                    });
                    const kind = if (router.focus.dialog) |dlg| dlg.kind else .approvals;
                    if (kind == .theme) {
                        drew = overlay_state.drawThemeDialog(&dialog_host, child, kind);
                    } else if (kind == .settings) {
                        drew = overlay_state.drawSettingsDialog(&dialog_host, child, kind);
                    } else if (dialog_provider) |provider| {
                        if (provider.vtable.draw) |draw_fn| {
                            drew = draw_fn(provider.ctx, &dialog_host, child, kind);
                        }
                    }
                }
            }
            if (!drew) drawDialogPlaceholder(root_win, layout, mode);
        }
        if (mode == .menu or mode == .dialog) root_win.hideCursor();

        const overlay_open = mode == .menu or mode == .dialog or routerIsRecreating(&router);
        toast_stack.draw(root_win, root_win.width, root_win.height, overlay_open) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
        };

        bar_renderer.drawIntoWindow(root_win, &bar_state) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
        };
        if (router.selectionRange()) |range| selection_mod.applyHighlight(root_win, range);
        vx.render(&frame_aw.writer) catch return error.Failed;
        writeFrameAll(request.streams.stdout_fd, frame_aw.written()) catch |err| switch (err) {
            error.WouldBlock => {},
            error.WriteFailed => return error.Failed,
        };
        frame_aw.writer.end = 0;

        osc2_ctl.flush() catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.WouldBlock, error.WriteFailed => {},
        };

        // Paint the current recreation frame before advancing one step so the
        // progress modal visibly shows `[>] step K` prior to executing it.
        if (dialog_provider) |provider| {
            if (routerIsRecreating(&router)) {
                try drainRecreationStdin(&router, request.streams.stdin_fd);
            }
            if (provider.vtable.tick) |tick_fn| tick_fn(provider.ctx, &dialog_host);
            overlay_state.syncDialogLayer();
        }
    }
}

/// @implements(TUI-SEL-001.I2#fddfdc41)
fn flushSelectionClipboard(
    allocator: std.mem.Allocator,
    vx: *vaxis.Vaxis,
    router: *router_mod.Router,
    frame_aw: *std.Io.Writer.Allocating,
    stdout_fd: c_int,
) void {
    const range = router.takeSelectionCopyRange() orelse return;
    const text = selection_mod.extractText(allocator, &vx.screen, range) catch return;
    defer allocator.free(text);
    if (text.len == 0) return;
    frame_aw.writer.end = 0;
    vx.copyToSystemClipboard(&frame_aw.writer, .{ .text = text }, null) catch {
        frame_aw.writer.end = 0;
        return;
    };
    writeFrameAll(stdout_fd, frame_aw.written()) catch |log_err| security.log.warn("failed to write clipboard escape sequence", log_err);
    frame_aw.writer.end = 0;
}

const max_event_drain_batches: usize = 8;

/// Drain queued worker events in bounded batches (up to 8 * 32 = 256 events).
fn drainLiveEvents(
    worker: *sandbox.events.EventWorker,
    dialog_provider: ?*const DialogProvider,
    dialog_host: *DialogHost,
    toast_stack: ?*toast.ToastStack,
    now_ms: u64,
    live_toasts_enabled: bool,
) usize {
    var ev_buf: [32]sandbox.backend.Event = undefined;
    var drained: usize = 0;
    var batches: usize = 0;
    while (batches < max_event_drain_batches) : (batches += 1) {
        const ev_count = worker.drainEvents(&ev_buf);
        if (ev_count == 0) break;
        for (ev_buf[0..ev_count]) |*ev| {
            if (live_toasts_enabled) {
                if (toast_stack) |stack| {
                    if (isBlockedNetworkEvent(ev)) {
                        stack.pushBlocked(ev.host orelse "<unknown>", now_ms);
                    } else if (isApprovalClosedEvent(ev)) {
                        if (ev.id) |id| stack.resolveApproval(id);
                    }
                }
            }
            if (dialog_provider) |provider| {
                if (provider.vtable.event) |event_fn| event_fn(provider.ctx, dialog_host, ev);
            }
            worker.freeEvent(ev);
        }
        drained += ev_count;
        if (ev_count < ev_buf.len) break;
    }
    return drained;
}

/// Run the live interactive TUI session for `request`, returning the process exit code.
pub fn run(allocator: std.mem.Allocator, request: terminal.cli.SessionRequest) u8 {
    return runWithProvider(allocator, request, null);
}

fn runWithProvider(allocator: std.mem.Allocator, request: terminal.cli.SessionRequest, dialog_provider: ?*const DialogProvider) u8 {
    var session = terminal.cli.TerminalSession.init(request.streams);
    var sig_guard = terminal.cli.SignalGuard.init() catch {
        writeFdBestEffort(request.streams.stderr_fd, "perithek: failed to install signal handlers\n");
        return 1;
    };
    defer sig_guard.deinit();
    session.enter(allocator, "perithek") catch {
        writeFdBestEffort(request.streams.stderr_fd, "perithek: failed to enter host terminal session\n");
        return 1;
    };

    var tail = ExitTail{};
    var result = SessionResult{};
    var out_of_memory = false;
    {
        defer session.deinit();
        result = runSessionLoop(allocator, request, &sig_guard, &tail, session.hostTerminal(), dialog_provider) catch |err| switch (err) {
            error.OutOfMemory => blk: {
                out_of_memory = true;
                break :blk SessionResult{ .exit_code = 1 };
            },
            error.Failed => SessionResult{ .exit_code = 1 },
        };
    }
    if (out_of_memory) {
        writeFdBestEffort(request.streams.stderr_fd, "perithek: out of memory in TUI session\n");
    }
    if (result.agent_failed) {
        emitExitDiagnostic(allocator, request.streams.stderr_fd, result.agent_name, result.exit_code, &tail);
    }
    return result.exit_code;
}

// ============================================================================
// Tests
// ============================================================================

const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;

test "session exit tail captures last 20 non-empty sanitized visible lines" {
    const allocator = std.testing.allocator;
    var vt_state = try terminal.vt.VtState.init(allocator, 80, 32);
    defer vt_state.deinit();
    for (0..25) |i| {
        var line_buf: [96]u8 = undefined;
        const line = try std.fmt.bufPrint(&line_buf, "\x1b[31mline-{d}\x1b[0m\r\n", .{i});
        try vt_state.feed(line);
    }
    try vt_state.feed("\x1b]2;hidden\x07red secret\r\n");
    // Add blank rows after content to prove blank lines are skipped.
    try vt_state.feed("\r\n\r\n");

    var tail = ExitTail{};
    try captureExitTail(allocator, vt_state, &tail);
    try expectEqual(@as(usize, 20), tail.count);
    try expect(tail.len <= max_exit_tail_bytes);
    const first = tail.line(0);
    try expect(std.mem.indexOf(u8, first, "line-6") != null);
    const last = tail.line(19);
    try expect(std.mem.indexOf(u8, last, "red secret") != null);
    try expect(std.mem.indexOf(u8, last, "hidden") == null);
    for (0..tail.count) |i| {
        const text = tail.line(i);
        try expect(text.len > 0);
        try expect(std.mem.indexOfScalar(u8, text, 0x1b) == null);
        try expect(std.mem.indexOfScalar(u8, text, 0x07) == null);
    }
}

test "session exit tail bounds captured bytes to 4 KiB" {
    const allocator = std.testing.allocator;
    var vt_state = try terminal.vt.VtState.init(allocator, 400, 30);
    defer vt_state.deinit();
    var big: [300]u8 = @splat('A');
    for (0..30) |_| {
        try vt_state.feed(&big);
        try vt_state.feed("\r\n");
    }
    var tail = ExitTail{};
    try captureExitTail(allocator, vt_state, &tail);
    try expect(tail.count <= max_exit_lines);
    try expect(tail.count > 0);
    try expect(tail.len <= max_exit_tail_bytes);
    try expect(tail.bytes().len == tail.len);
}

test "session post-alt-screen diagnostic emits sanitized header and tail to stderr" {
    const allocator = std.testing.allocator;
    var vt_state = try terminal.vt.VtState.init(allocator, 80, 10);
    defer vt_state.deinit();
    try vt_state.feed("\x1b[31mboom \x1b]2;hijack\x07failed\x07\r\n");

    var tail = ExitTail{};
    try captureExitTail(allocator, vt_state, &tail);
    try expectEqual(@as(usize, 1), tail.count);

    var fds: [2]c_int = .{ -1, -1 };
    try expectEqual(@as(c_int, 0), std.c.pipe(&fds));
    defer {
        if (fds[0] >= 0) _ = std.c.close(fds[0]);
        if (fds[1] >= 0) _ = std.c.close(fds[1]);
    }
    emitExitDiagnostic(allocator, fds[1], "opencode", 7, &tail);
    _ = std.c.close(fds[1]);
    fds[1] = -1;
    var buf: [2048]u8 = undefined;
    var total: usize = 0;
    while (true) {
        const rc = std.c.read(fds[0], buf[total..].ptr, buf.len - total);
        if (rc > 0) {
            total += @intCast(rc);
            continue;
        }
        break;
    }
    const text = buf[0..total];
    try expect(std.mem.startsWith(u8, text, "perithek: opencode exited with status 7\n"));
    try expect(std.mem.indexOf(u8, text, "boom ") != null);
    try expect(std.mem.indexOf(u8, text, "failed") != null);
    try expect(std.mem.indexOf(u8, text, "hijack") == null);
    try expect(std.mem.indexOfScalar(u8, text, 0x1b) == null);
    try expect(std.mem.indexOf(u8, text, "\x07") == null);
}

test "SessionRunner hook dispatches via terminal.cli.runCli" {
    const allocator = std.testing.allocator;
    const Recording = struct {
        called: bool = false,
        code: u8 = 37,
        vm_shell_buf: [32]u8 = undefined,
        vm_shell_len: usize = 0,
        sandbox_buf: [64]u8 = undefined,
        sandbox_len: usize = 0,

        fn recordingRunFn(ctx: ?*anyopaque, _: std.mem.Allocator, request: terminal.cli.SessionRequest) u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.called = true;
            const shell = request.vm_shell;
            const n = @min(shell.len, self.vm_shell_buf.len);
            @memcpy(self.vm_shell_buf[0..n], shell[0..n]);
            self.vm_shell_len = n;
            const name = request.plan.resolved_name.slice();
            const m = @min(name.len, self.sandbox_buf.len);
            @memcpy(self.sandbox_buf[0..m], name[0..m]);
            self.sandbox_len = m;
            return self.code;
        }

        fn runner(self: *@This()) terminal.cli.SessionRunner {
            return .{ .ctx = self, .vtable = &recording_vtable };
        }

        const recording_vtable = terminal.cli.SessionRunner.VTable{ .run = recordingRunFn };
    };

    const TestEnvStore = struct {
        fn readMergedFn(
            _: ?*anyopaque,
            _: std.Io,
            alloc: std.mem.Allocator,
            _: []const u8,
            _: ?[]const u8,
        ) terminal.cli.EnvStoreError!terminal.cli.EnvSnapshot {
            const paths = try alloc.alloc([]const u8, 1);
            errdefer alloc.free(paths);
            paths[0] = try alloc.dupe(u8, "./sbxenv.yaml");
            const agent = try alloc.dupe(u8, "claude");
            return .{ .local_exists = true, .agent = agent, .env_paths = paths };
        }

        fn writeLocalFn(
            _: ?*anyopaque,
            _: std.Io,
            _: std.mem.Allocator,
            _: terminal.cli.WriteLocalRequest,
        ) terminal.cli.EnvStoreError!void {
            return;
        }

        fn asStore() terminal.cli.EnvStore {
            return .{ .ctx = null, .vtable = &env_vtable };
        }

        const env_vtable = terminal.cli.EnvStore.VTable{
            .readMerged = readMergedFn,
            .writeLocal = writeLocalFn,
        };
    };

    const configLoader = struct {
        fn load(
            _: std.Io,
            alloc: std.mem.Allocator,
            env: config.config.Env,
        ) config.config.Error!config.HostConfig {
            return config.HostConfig.defaults(alloc, env);
        }
    }.load;

    const HostPty = struct {
        master: c_int,
        slave: c_int,

        fn open() !@This() {
            var master: c_int = -1;
            var slave: c_int = -1;
            var winsize = std.posix.winsize{ .row = 24, .col = 80, .xpixel = 0, .ypixel = 0 };
            if (openpty(&master, &slave, null, null, &winsize) != 0) return error.OpenPtyFailed;
            return .{ .master = master, .slave = slave };
        }

        fn deinit(self: *@This()) void {
            if (self.master >= 0) _ = std.c.close(self.master);
            if (self.slave >= 0) _ = std.c.close(self.slave);
            self.master = -1;
            self.slave = -1;
        }
    };

    var pty = try HostPty.open();
    defer pty.deinit();
    var rec = Recording{};
    const argv = [_][]const u8{ "perithek", "run", "--name", "hook-box" };
    const code = terminal.cli.runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = pty.slave, .stdout_fd = pty.slave, .stderr_fd = pty.slave },
        .env_store = TestEnvStore.asStore(),
        .config_loader = configLoader,
        .session_runner = rec.runner(),
    }, &argv);
    try expectEqual(@as(u8, 37), code);
    try expect(rec.called);
    try expectEqualStrings("bash", rec.vm_shell_buf[0..rec.vm_shell_len]);
    try expectEqualStrings("hook-box", rec.sandbox_buf[0..rec.sandbox_len]);
}

fn waitUntilDone(ctx: anytype, timeout_ms: usize) bool {
    var waited: usize = 0;
    while (waited <= timeout_ms) : (waited += 5) {
        if (ctx.done()) return true;
        sleepMs(5);
    }
    return ctx.done();
}

const NoticeTestBackend = struct {
    inner: sandbox.backend.SbxBackend,
    events: []const []const u8,
    released: std.atomic.Value(usize) = .init(0),
    next_index: std.atomic.Value(usize) = .init(0),
    shutdown: std.atomic.Value(bool) = .init(false),

    fn from(ctx: ?*anyopaque) *NoticeTestBackend {
        return @ptrCast(@alignCast(ctx.?));
    }

    fn backend(self: *NoticeTestBackend) sandbox.backend.SbxBackend {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn listSandboxes(ctx: ?*anyopaque, allocator: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.SandboxInfo) {
        return from(ctx).inner.listSandboxes(allocator);
    }
    fn loadNetworkLog(ctx: ?*anyopaque, allocator: std.mem.Allocator, sbx: []const u8) sandbox.backend.Outcome([]sandbox.backend.NetworkLogEntry) {
        return from(ctx).inner.loadNetworkLog(allocator, sbx);
    }
    fn listPolicies(ctx: ?*anyopaque, allocator: std.mem.Allocator, sbx: []const u8) sandbox.backend.Outcome([]sandbox.backend.PolicyRule) {
        return from(ctx).inner.listPolicies(allocator, sbx);
    }
    fn listApprovals(ctx: ?*anyopaque, allocator: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.ApprovalRequest) {
        return from(ctx).inner.listApprovals(allocator);
    }
    fn respondApproval(ctx: ?*anyopaque, allocator: std.mem.Allocator, approval_id: []const u8, option_id: []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).inner.respondApproval(allocator, approval_id, option_id);
    }
    fn listSecrets(ctx: ?*anyopaque, allocator: std.mem.Allocator, sbx: []const u8) sandbox.backend.Outcome([]sandbox.backend.SecretEntry) {
        return from(ctx).inner.listSecrets(allocator, sbx);
    }
    fn setSecret(ctx: ?*anyopaque, allocator: std.mem.Allocator, service: []const u8, options: sandbox.backend.SetSecretOptions, secret: ?*security.secret_buf.DefaultSecretBuffer) sandbox.backend.Outcome(void) {
        return from(ctx).inner.setSecret(allocator, service, options, secret);
    }
    fn removeSecret(ctx: ?*anyopaque, allocator: std.mem.Allocator, service: []const u8, sbx: []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).inner.removeSecret(allocator, service, sbx);
    }
    fn allowNetwork(ctx: ?*anyopaque, allocator: std.mem.Allocator, sbx: []const u8, host: []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).inner.allowNetwork(allocator, sbx, host);
    }
    fn denyNetwork(ctx: ?*anyopaque, allocator: std.mem.Allocator, sbx: []const u8, host: []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).inner.denyNetwork(allocator, sbx, host);
    }
    fn removeNetworkRule(ctx: ?*anyopaque, allocator: std.mem.Allocator, sbx: []const u8, selector: sandbox.backend.RemoveRuleSelector) sandbox.backend.Outcome(void) {
        return from(ctx).inner.removeNetworkRule(allocator, sbx, selector);
    }
    fn removeEnvironment(ctx: ?*anyopaque, allocator: std.mem.Allocator, paths: []const []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).inner.removeEnvironment(allocator, paths);
    }
    fn runEnvironment(ctx: ?*anyopaque, allocator: std.mem.Allocator, paths: []const []const u8, args: []const []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).inner.runEnvironment(allocator, paths, args);
    }
    fn execEnvironment(ctx: ?*anyopaque, allocator: std.mem.Allocator, paths: []const []const u8, command: []const []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).inner.execEnvironment(allocator, paths, command);
    }

    fn streamEvents(ctx: ?*anyopaque, allocator: std.mem.Allocator, callback: sandbox.backend.EventCallback) sandbox.backend.Outcome(void) {
        const self = from(ctx);
        while (true) {
            const idx = self.next_index.load(.acquire);
            if (idx < self.events.len and idx < self.released.load(.acquire)) {
                self.next_index.store(idx + 1, .release);
                var event = sandbox.json_parsers.parseEventLine(allocator, self.events[idx]) catch {
                    return .{ .err = .{ .kind = .malformed_json } };
                };
                defer event.deinit(allocator);
                callback.on_event(callback.ctx, &event);
                continue;
            }
            if (self.shutdown.load(.acquire)) return .{ .ok = {} };
            sleepMs(2);
        }
    }

    const vtable = sandbox.backend.SbxBackend.VTable{
        .listSandboxes = listSandboxes,
        .loadNetworkLog = loadNetworkLog,
        .listPolicies = listPolicies,
        .listApprovals = listApprovals,
        .respondApproval = respondApproval,
        .listSecrets = listSecrets,
        .setSecret = setSecret,
        .removeSecret = removeSecret,
        .allowNetwork = allowNetwork,
        .denyNetwork = denyNetwork,
        .removeNetworkRule = removeNetworkRule,
        .removeEnvironment = removeEnvironment,
        .runEnvironment = runEnvironment,
        .execEnvironment = execEnvironment,
        .streamEvents = streamEvents,
    };
};

const RecordingOscWriter = struct {
    buf: [2048]u8 = undefined,
    len: usize = 0,

    fn write(ctx: ?*anyopaque, bytes: []const u8) osc2.WriteError!void {
        const self: *RecordingOscWriter = @ptrCast(@alignCast(ctx.?));
        const n = @min(bytes.len, self.buf.len - self.len);
        @memcpy(self.buf[self.len..][0..n], bytes[0..n]);
        self.len += n;
    }

    fn port(self: *RecordingOscWriter) osc2.Writer {
        return .{ .ctx = self, .writeFn = write };
    }

    fn take(self: *RecordingOscWriter, dest: []u8) []const u8 {
        const n = @min(self.len, dest.len);
        @memcpy(dest[0..n], self.buf[0..n]);
        self.len = 0;
        return dest[0..n];
    }
};

test "session OverlayState.notice filters non-approvals dialogs and suppresses only approvals unread" {
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"my-box\",\"id\":\"sbx-1\",\"agent\":\"opencode\",\"status\":\"running\"}]",
        .approvals_json = "[]",
    });
    const event_lines = [_][]const u8{
        "{\"id\":\"e1\",\"type\":\"network.blocked\",\"sandbox_name\":\"my-box\",\"data\":{\"host\":\"h1.example.com\"}}",
        "{\"id\":\"e2\",\"type\":\"network.blocked\",\"sandbox_name\":\"my-box\",\"data\":{\"host\":\"h2.example.com\"}}",
        "{\"id\":\"e3\",\"type\":\"network.blocked\",\"sandbox_name\":\"my-box\",\"data\":{\"host\":\"h3.example.com\"}}",
        "{\"id\":\"e4\",\"type\":\"network.blocked\",\"sandbox_name\":\"my-box\",\"data\":{\"host\":\"h4.example.com\"}}",
        "{\"id\":\"e5\",\"type\":\"network.blocked\",\"sandbox_name\":\"my-box\",\"data\":{\"host\":\"h5.example.com\"}}",
    };
    var backend = NoticeTestBackend{
        .inner = fake.asBackend(),
        .events = &event_lines,
    };
    backend.released.store(1, .release);

    const worker = try sandbox.events.EventWorker.start(allocator, backend.backend(), .{
        .sandbox_name = "my-box",
        .io = std.testing.io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 10,
        .max_backoff_ms = 20,
    });
    defer {
        backend.shutdown.store(true, .release);
        worker.deinit();
    }

    var rec = RecordingOscWriter{};
    var ctl = try osc2.Osc2Controller.init(allocator, .{
        .agent = "opencode",
        .sandbox = "my-box",
        .writer = rec.port(),
    });
    defer ctl.deinit();

    const Wait = struct {
        worker: *sandbox.events.EventWorker,
        unread: ?u64 = null,
        baseline: ?[]const u8 = null,
        fn done(self: *@This()) bool {
            if (self.unread) |expected| {
                if (self.worker.summary().unread_count != expected) return false;
            }
            if (self.baseline) |host| {
                if (self.worker.baselineForHost(host) < 1) return false;
            }
            return true;
        }
    };

    var wait = Wait{ .worker = worker, .unread = 1 };
    try expect(waitUntilDone(&wait, 3000));

    var overlay = OverlayState{ .worker = worker, .osc2_ctl = &ctl };
    // Network/Secrets/Folders openings never clear unread or suppress increments.
    overlay.handleNotice(.{ .kind = .dialog_opened, .dialog_kind = .network });
    try expectEqual(@as(u64, 1), worker.summary().unread_count);
    try expect(!ctl.dialog_open);

    backend.released.store(2, .release);
    wait = .{ .worker = worker, .unread = 2 };
    try expect(waitUntilDone(&wait, 3000));

    overlay.handleNotice(.{ .kind = .dialog_opened, .dialog_kind = .secrets });
    try expectEqual(@as(u64, 2), worker.summary().unread_count);
    try expect(!ctl.dialog_open);

    backend.released.store(3, .release);
    wait = .{ .worker = worker, .unread = 3 };
    try expect(waitUntilDone(&wait, 3000));

    overlay.handleNotice(.{ .kind = .dialog_opened, .dialog_kind = .folders });
    try expectEqual(@as(u64, 3), worker.summary().unread_count);
    try expect(!ctl.dialog_open);
    overlay.handleNotice(.{ .kind = .dialog_closed, .dialog_kind = .folders });
    try expectEqual(@as(u64, 3), worker.summary().unread_count);
    try expect(!ctl.dialog_open);

    // Approvals dialog resets unread and immediately updates OSC 2.
    ctl.setCounters(0, 3);
    try ctl.flush();
    var out_buf: [512]u8 = undefined;
    _ = rec.take(&out_buf);
    overlay.handleNotice(.{ .kind = .dialog_opened, .dialog_kind = .approvals });
    try expect(ctl.dialog_open);
    try expectEqual(@as(u64, 0), worker.summary().unread_count);
    const emitted = rec.take(&out_buf);
    try expect(std.mem.indexOf(u8, emitted, "perithek · my-box\x07") != null);
    try expect(std.mem.indexOf(u8, emitted, "[!") == null);

    // Alerts arriving while approvals is open update baselines but stay suppressed.
    backend.released.store(4, .release);
    wait = .{ .worker = worker, .unread = 0, .baseline = "h4.example.com" };
    try expect(waitUntilDone(&wait, 3000));
    try expectEqual(@as(u64, 0), worker.summary().unread_count);

    // Closing non-approvals does not affect approvals dialog state; closing approvals resumes unread.
    overlay.handleNotice(.{ .kind = .dialog_closed, .dialog_kind = .network });
    try expect(ctl.dialog_open);
    overlay.handleNotice(.{ .kind = .dialog_closed, .dialog_kind = .approvals });
    try expect(!ctl.dialog_open);
    try expectEqual(@as(u64, 0), worker.summary().unread_count);
    backend.released.store(5, .release);
    wait = .{ .worker = worker, .unread = 1, .baseline = "h5.example.com" };
    try expect(waitUntilDone(&wait, 3000));
}

const SessionFakeSpawner = struct {
    exit_code: u8 = 7,
    output: []const u8 = "boom-error\r\n",

    fn spawn(ctx: ?*anyopaque, allocator: std.mem.Allocator, request: terminal.manager.SpawnRequest) terminal.manager.Error!*terminal.pty.PtyHandle {
        const self: *@This() = @ptrCast(@alignCast(ctx.?));
        const handle = try terminal.pty.PtyHandle.initFakeWithSize(
            allocator,
            .{ .code = self.exit_code },
            request.rows,
            request.cols,
        );
        handle.pushOutput(self.output);
        return handle;
    }
};

fn makeSessionTerminalFixture(
    allocator: std.mem.Allocator,
    spawner: *SessionFakeSpawner,
    mgr: *terminal.manager.Manager,
    tail: *ExitTail,
    captured: *bool,
) !SessionTerminal {
    mgr.* = terminal.manager.Manager.init(allocator, .{
        .context = .{ .env_paths = &.{} },
        .rows = 24,
        .cols = 80,
        .spawner = .{ .ctx = spawner, .spawnFn = SessionFakeSpawner.spawn },
        .stderr_fd = null,
    });
    try mgr.startup();
    return .{
        .allocator = allocator,
        .mgr = mgr,
        .inner = router_mod.TerminalPort.fromManager(mgr),
        .tail = tail,
        .tail_captured = captured,
    };
}

test "session immediate non-zero exit captures sanitized tail before Manager.tick reaps agent" {
    const allocator = std.testing.allocator;
    var spawner = SessionFakeSpawner{ .exit_code = 7, .output = "\x1b[31mboom-error\x1b]2;hijack\x07\r\n" };
    var mgr: terminal.manager.Manager = undefined;
    var tail = ExitTail{};
    var captured = false;
    var st = try makeSessionTerminalFixture(allocator, &spawner, &mgr, &tail, &captured);
    defer mgr.deinit();
    var router = try router_mod.Router.init(allocator, .{
        .terminal = st.port(),
        .overlay = router_mod.OverlaySink.noop(),
    });
    defer router.deinit();
    // Host stdin bytes arrive on the same tick as the child's exit.
    _ = try router.feedHostBytes("x");
    try router.pollTick();
    try expect(router.exitRequested());
    try expectEqual(@as(u8, 7), router.exitCode());
    try expect(captured);
    try expectEqual(@as(usize, 1), tail.count);
    const line = tail.line(0);
    try expect(std.mem.indexOf(u8, line, "boom-error") != null);
    try expect(std.mem.indexOf(u8, line, "hijack") == null);
    try expect(std.mem.indexOfScalar(u8, line, 0x1b) == null);
    try expect(mgr.agentHandle() == null);
}

test "session feedHostBytes lifecycle path captures exit tail before reaping" {
    const allocator = std.testing.allocator;
    var spawner = SessionFakeSpawner{ .exit_code = 9, .output = "late-stderr\r\n" };
    var mgr: terminal.manager.Manager = undefined;
    var tail = ExitTail{};
    var captured = false;
    var st = try makeSessionTerminalFixture(allocator, &spawner, &mgr, &tail, &captured);
    defer mgr.deinit();
    var router = try router_mod.Router.init(allocator, .{
        .terminal = st.port(),
        .overlay = router_mod.OverlaySink.noop(),
    });
    defer router.deinit();
    // A blocked write on host input routes through writeActivePty's blocked
    // branch, which triggers pollLifecycleAndApply -> our capture wrapper.
    router.agent_write_blocked = true;
    _ = try router.feedHostBytes("x");
    try expect(captured);
    try expectEqual(@as(usize, 1), tail.count);
    try expect(std.mem.indexOf(u8, tail.line(0), "late-stderr") != null);
    try expect(router.exitRequested());
    try expectEqual(@as(u8, 9), router.exitCode());
    try expect(mgr.agentHandle() == null);
}

fn setNonblockingFd(fd: c_int) bool {
    const flags_raw = std.c.fcntl(fd, std.c.F.GETFL);
    if (flags_raw < 0) return false;
    var flags: std.c.O = @bitCast(@as(u32, @intCast(flags_raw)));
    flags.NONBLOCK = true;
    return std.c.fcntl(fd, std.c.F.SETFL, @as(c_int, @bitCast(flags))) >= 0;
}

fn fillPipeToEagain(fd: c_int) !usize {
    const chunk: [4096]u8 = @splat('F');
    var filled: usize = 0;
    while (true) {
        const rc = std.c.write(fd, &chunk, chunk.len);
        if (rc > 0) {
            filled += @intCast(rc);
            continue;
        }
        if (rc < 0 and std.posix.errno(rc) == .AGAIN) break;
        if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
        return error.TestUnexpectedResult;
    }
    var one = [1]u8{'F'};
    while (true) {
        const rc = std.c.write(fd, &one, 1);
        if (rc > 0) {
            filled += @intCast(rc);
            continue;
        }
        if (rc < 0 and std.posix.errno(rc) == .AGAIN) break;
        if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
        return error.TestUnexpectedResult;
    }
    return filled;
}

test "session OscWriter returns WouldBlock on offset 0 and completes partial sequences" {
    const osc = "\x1b]2;[!2] perithek · my-box\x07";
    {
        var fds: [2]c_int = .{ -1, -1 };
        try expectEqual(@as(c_int, 0), std.c.pipe(&fds));
        defer {
            _ = std.c.close(fds[0]);
            _ = std.c.close(fds[1]);
        }
        try expect(setNonblockingFd(fds[1]));
        try expect(setNonblockingFd(fds[0]));
        const filled = try fillPipeToEagain(fds[1]);
        var writer = OscWriter{ .fd = fds[1] };
        try std.testing.expectError(error.WouldBlock, writer.writeBytes(osc));
        // Nothing from the OSC sequence may have leaked into the full pipe.
        var drained: usize = 0;
        var buf: [4096]u8 = undefined;
        while (drained < filled) {
            const rc = std.c.read(fds[0], &buf, @min(buf.len, filled - drained));
            if (rc > 0) {
                const n: usize = @intCast(rc);
                for (buf[0..n]) |b| try expectEqual(@as(u8, 'F'), b);
                drained += n;
                continue;
            }
            if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
            return error.TestUnexpectedResult;
        }
        const extra = std.c.read(fds[0], &buf, 1);
        try expect(extra < 0 and std.posix.errno(extra) == .AGAIN);

        // Retry on the now-empty pipe succeeds with the complete sequence.
        try writer.writeBytes(osc);
        var osc_read: [128]u8 = undefined;
        const got = std.c.read(fds[0], &osc_read, osc_read.len);
        try expect(got == @as(isize, @intCast(osc.len)));
        try std.testing.expectEqualStrings(osc, osc_read[0..@intCast(got)]);
    }

    {
        const Partial = struct {
            buf: [128]u8 = undefined,
            written: usize = 0,
            calls: usize = 0,

            fn raw(fd: c_int, ctx: ?*anyopaque, bytes: []const u8) isize {
                _ = fd;
                const self: *@This() = @ptrCast(@alignCast(ctx.?));
                self.calls += 1;
                if (self.calls == 1) {
                    const n = @min(bytes.len, 8);
                    @memcpy(self.buf[self.written..][0..n], bytes[0..n]);
                    self.written += n;
                    return @intCast(n);
                }
                if (self.calls == 2) {
                    std.c._errno().* = @intCast(@backingInt(std.c.E.AGAIN));
                    return -1;
                }
                @memcpy(self.buf[self.written..][0..bytes.len], bytes);
                self.written += bytes.len;
                return @intCast(bytes.len);
            }
        };
        var partial = Partial{};
        var writer = OscWriter{ .fd = 1 };
        try writer.writeBytesWith(osc, &partial, Partial.raw);
        try expectEqual(@as(usize, 3), partial.calls);
        try expect(writer.partial_retries > 0);
        try std.testing.expectEqualStrings(osc, partial.buf[0..partial.written]);
    }
}

extern "c" fn openpty(
    amaster: *c_int,
    aslave: *c_int,
    name: [*c]u8,
    termp: ?*anyopaque,
    winp: ?*anyopaque,
) c_int;

const expectEqualStrings = std.testing.expectEqualStrings;

const ProviderTestPort = struct {
    fn writeInput(_: ?*anyopaque, _: []const u8) router_mod.PortError!void {}
    fn writePaste(_: ?*anyopaque, _: []const u8) router_mod.PortError!void {}
    fn mouse(_: ?*anyopaque, _: router_mod.PtyMouseEvent) router_mod.PortError!router_mod.MouseResult {
        return .ignored;
    }
    fn scrollShortcut(_: ?*anyopaque, _: router_mod.ScrollKey, _: bool) bool {
        return false;
    }
    fn toggleGuest(_: ?*anyopaque) router_mod.PortError!void {}
    fn syncFocus(_: ?*anyopaque, _: router_mod.FocusStateView) router_mod.PortError!void {}
    fn pollLifecycle(_: ?*anyopaque) router_mod.PortError!router_mod.LifecycleResult {
        return .{ .kind = .none };
    }
    fn hasVm(_: ?*anyopaque) bool {
        return false;
    }
    fn hasAgent(_: ?*anyopaque) bool {
        return true;
    }
    const vtable = router_mod.TerminalPort.VTable{
        .writeInput = writeInput,
        .writePaste = writePaste,
        .mouse = mouse,
        .scrollShortcut = scrollShortcut,
        .toggleGuest = toggleGuest,
        .syncFocus = syncFocus,
        .pollLifecycle = pollLifecycle,
        .hasVm = hasVm,
        .hasAgent = hasAgent,
    };
};

test "TUI-SEL-001.I2 drag release flushes selection via OSC 52 and clears pending copy" {
    // @test(TUI-SEL-001.I2#fddfdc41)
    const allocator = std.testing.allocator;
    var env_map = try std.testing.environ.createMap(allocator);
    defer env_map.deinit();
    var vx = try vaxis.Vaxis.init(std.testing.io, allocator, &env_map, .{});
    var setup = std.Io.Writer.Allocating.init(allocator);
    defer setup.deinit();
    var frame = std.Io.Writer.Allocating.init(allocator);
    defer frame.deinit();
    var deinit_writer = std.Io.Writer.Allocating.init(allocator);
    defer deinit_writer.deinit();
    defer vx.deinit(allocator, &deinit_writer.writer);
    try vx.resize(allocator, &setup.writer, .{ .rows = 4, .cols = 16, .x_pixel = 0, .y_pixel = 0 });
    try vx.render(&setup.writer);
    const win = vx.window();
    win.writeCell(0, 0, .{ .char = .{ .grapheme = "h", .width = 1 } });
    win.writeCell(1, 0, .{ .char = .{ .grapheme = "i", .width = 1 } });

    var router = try router_mod.Router.init(allocator, .{
        .terminal = .{ .ctx = null, .vtable = &ProviderTestPort.vtable },
        .overlay = router_mod.OverlaySink.noop(),
    });
    defer router.deinit();
    _ = try router.handleMouse(.{ .col = 0, .row = 0, .button = .left, .action = .press });
    _ = try router.handleMouse(.{ .col = 1, .row = 0, .button = .left, .action = .motion });
    _ = try router.handleMouse(.{ .col = 1, .row = 0, .button = .left, .action = .release });
    try expect(router.selection.copy_pending);
    try expect(router.selectionRange() != null);

    var fds: [2]c_int = .{ -1, -1 };
    try expectEqual(@as(c_int, 0), std.c.pipe(&fds));
    defer {
        if (fds[0] >= 0) _ = std.c.close(fds[0]);
        if (fds[1] >= 0) _ = std.c.close(fds[1]);
    }
    flushSelectionClipboard(allocator, &vx, &router, &frame, fds[1]);
    try expect(!router.selection.copy_pending);
    _ = std.c.close(fds[1]);
    fds[1] = -1;
    var buf: [512]u8 = undefined;
    var total: usize = 0;
    while (true) {
        const rc = std.c.read(fds[0], buf[total..].ptr, buf.len - total);
        if (rc > 0) {
            total += @intCast(rc);
            continue;
        }
        break;
    }
    const osc = buf[0..total];
    try expect(std.mem.startsWith(u8, osc, "\x1b]52;c;"));
    const payload = osc["\x1b]52;c;".len..];
    var encoded_buf: [16]u8 = undefined;
    const encoded = std.base64.standard.Encoder.encode(&encoded_buf, "hi");
    try expect(std.mem.startsWith(u8, payload, encoded));
    try expect(std.mem.indexOf(u8, payload, "\x1b\\") != null);

    // A second flush does not send a duplicate clipboard sequence.
    var fds2: [2]c_int = .{ -1, -1 };
    try expectEqual(@as(c_int, 0), std.c.pipe(&fds2));
    defer {
        if (fds2[0] >= 0) _ = std.c.close(fds2[0]);
        if (fds2[1] >= 0) _ = std.c.close(fds2[1]);
    }
    flushSelectionClipboard(allocator, &vx, &router, &frame, fds2[1]);
    _ = std.c.close(fds2[1]);
    fds2[1] = -1;
    try expectEqual(@as(isize, 0), std.c.read(fds2[0], &buf, buf.len));
}

test "FLD-REC-001.I5 drainRecreationStdin discards queued Esc, Alt+H, Ctrl+G, and text while recreating" {
    // @test(FLD-REC-001.I5#f6e28d80)
    const allocator = std.testing.allocator;
    const RecordingPort = struct {
        writes: usize = 0,
        fn writeInput(ctx: ?*anyopaque, _: []const u8) router_mod.PortError!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.writes += 1;
        }
        const vtable = router_mod.TerminalPort.VTable{
            .writeInput = writeInput,
            .writePaste = ProviderTestPort.writePaste,
            .mouse = ProviderTestPort.mouse,
            .scrollShortcut = ProviderTestPort.scrollShortcut,
            .toggleGuest = ProviderTestPort.toggleGuest,
            .syncFocus = ProviderTestPort.syncFocus,
            .pollLifecycle = ProviderTestPort.pollLifecycle,
            .hasVm = ProviderTestPort.hasVm,
            .hasAgent = ProviderTestPort.hasAgent,
        };
    };
    var port = RecordingPort{};
    var router = try router_mod.Router.init(allocator, .{
        .terminal = .{ .ctx = &port, .vtable = &RecordingPort.vtable },
        .overlay = router_mod.OverlaySink.noop(),
    });
    defer router.deinit();
    try router.openDialogForHost(.folders);
    try router.enterConfirm();
    try router.beginRecreation(.host_user_key);
    try expect(routerIsRecreating(&router));

    var fds: [2]c_int = .{ -1, -1 };
    try expectEqual(@as(c_int, 0), std.c.pipe(&fds));
    defer {
        _ = std.c.close(fds[0]);
        _ = std.c.close(fds[1]);
    }
    try expect(setNonblockingFd(fds[0]));
    const input = "\x1b\x1bh\x07typed-during-recreation";
    var written: usize = 0;
    while (written < input.len) {
        const rc = std.c.write(fds[1], input[written..].ptr, input.len - written);
        if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
        if (rc <= 0) return error.TestUnexpectedResult;
        written += @intCast(rc);
    }
    try drainRecreationStdin(&router, fds[0]);
    try expectEqual(@as(usize, 0), port.writes);
    try expect(routerIsRecreating(&router));
    var pfd = [_]std.posix.pollfd{.{ .fd = fds[0], .events = std.posix.POLL.IN, .revents = 0 }};
    try expectEqual(@as(usize, 0), try std.posix.poll(&pfd, 0));
}

test "NET-IN-001 DialogProvider hook opens dialogs, forwards keys and syncs FocusMachine subform/confirm/escape" {
    // @test(NET-IN-001#94a69b9d)
    const allocator = std.testing.allocator;
    const Harness = struct {
        opened: usize = 0,
        keyed: usize = 0,
        closed: usize = 0,
        escaped: usize = 0,
        layer: focus.DialogLayer = .root,
        next_layer: ?focus.DialogLayer = null,

        fn open(ctx: ?*anyopaque, _: *DialogHost, _: focus.DialogKind) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.opened += 1;
        }
        fn close(ctx: ?*anyopaque, _: focus.DialogKind) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.closed += 1;
        }
        fn key(ctx: ?*anyopaque, _: *DialogHost, _: focus.DialogKind, _: vaxis.Key) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.keyed += 1;
            if (self.next_layer) |layer| {
                self.layer = layer;
                self.next_layer = null;
            }
        }
        fn paste(_: ?*anyopaque, _: *DialogHost, _: focus.DialogKind, _: []const u8) void {}
        fn event(_: ?*anyopaque, _: *DialogHost, _: *const sandbox.backend.Event) void {}
        fn draw(_: ?*anyopaque, _: *DialogHost, _: vaxis.Window, _: focus.DialogKind) bool {
            return true;
        }
        fn layerFn(ctx: ?*anyopaque, _: focus.DialogKind) focus.DialogLayer {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            return self.layer;
        }
        fn escape(ctx: ?*anyopaque, _: *DialogHost, _: focus.DialogKind) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.escaped += 1;
            self.layer = .root;
        }
        const vtable = DialogProvider.VTable{
            .open = open,
            .close = close,
            .key = key,
            .paste = paste,
            .event = event,
            .draw = draw,
            .layer = layerFn,
            .escapeSublayer = escape,
        };
    };

    var harness = Harness{};
    const provider = DialogProvider{ .ctx = &harness, .vtable = &Harness.vtable };
    const worker: *sandbox.events.EventWorker = undefined;
    var osc_writer = OscWriter{ .fd = -1 };
    var osc = try osc2.Osc2Controller.init(allocator, .{
        .agent = "agent",
        .sandbox = "my-box",
        .writer = osc_writer.port(),
    });
    defer osc.deinit();
    var overlay = OverlayState{
        .worker = worker,
        .osc2_ctl = &osc,
        .provider = &provider,
    };
    var router = try router_mod.Router.init(allocator, .{
        .terminal = .{ .ctx = null, .vtable = &ProviderTestPort.vtable },
        .overlay = overlay.sink(),
    });
    defer router.deinit();
    var bar = status_bar.StatusBarState{};
    var host = DialogHost{
        .allocator = allocator,
        .backend = undefined,
        .worker = worker,
        .sandbox_name = "my-box",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
    };
    overlay.dialog_host = &host;

    try router.openDialogForHost(.network);
    try expectEqual(@as(usize, 1), harness.opened);
    try expectEqual(focus.DialogLayer.root, router.focus.dialog.?.layer);

    harness.next_layer = .sub_form;
    _ = try router.handleKey(.{ .codepoint = 'm' });
    try expectEqual(@as(usize, 1), harness.keyed);
    try expectEqual(focus.DialogLayer.sub_form, router.focus.dialog.?.layer);

    harness.next_layer = .confirm;
    _ = try router.handleKey(.{ .codepoint = 'a' });
    try expectEqual(focus.DialogLayer.confirm, router.focus.dialog.?.layer);

    harness.next_layer = .root;
    _ = try router.handleKey(.{ .codepoint = 'y' });
    try expectEqual(focus.DialogLayer.root, router.focus.dialog.?.layer);

    harness.layer = .confirm;
    try router.enterConfirm();
    try expectEqual(focus.DialogLayer.confirm, router.focus.dialog.?.layer);
    _ = try router.handleKey(.{ .codepoint = vaxis.Key.escape });
    try expectEqual(@as(usize, 1), harness.escaped);
    try expectEqual(focus.DialogLayer.root, router.focus.dialog.?.layer);
    try expect(router.currentFocus() == .dialog);

    _ = try router.handleKey(.{ .codepoint = vaxis.Key.escape });
    try expectEqual(@as(usize, 1), harness.closed);
    try expectEqual(focus.Focus.agent, router.currentFocus());
}

test "session DialogHost refreshBlockedHosts and approval override keep live counters stable" {
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[{\"host\":\"blocked-one.example.com\",\"count\":2},{\"host\":\"blocked-two.example.com\",\"count\":1}]}",
        .approvals_json = "[]",
    });
    var backend = NoticeTestBackend{ .inner = fake.asBackend(), .events = &.{} };
    const worker = try sandbox.events.EventWorker.start(allocator, backend.backend(), .{
        .sandbox_name = "my-box",
        .io = std.testing.io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 10,
        .max_backoff_ms = 20,
    });
    defer {
        backend.shutdown.store(true, .release);
        worker.deinit();
    }
    var waited: usize = 0;
    while (waited < 3000 and !(worker.summary().initialized and worker.summary().resync_generation > 0)) : (waited += 5) {
        sleepMs(5);
    }
    try expect(worker.summary().initialized and worker.summary().resync_generation > 0);

    var router = try router_mod.Router.init(allocator, .{
        .terminal = .{ .ctx = null, .vtable = &ProviderTestPort.vtable },
        .overlay = router_mod.OverlaySink.noop(),
    });
    defer router.deinit();
    var bar = status_bar.StatusBarState{};
    var osc_writer = RecordingOscWriter{};
    var osc = try osc2.Osc2Controller.init(allocator, .{
        .agent = "agent",
        .sandbox = "my-box",
        .writer = osc_writer.port(),
    });
    defer osc.deinit();
    var host = DialogHost{
        .allocator = allocator,
        .backend = backend.backend(),
        .worker = worker,
        .sandbox_name = "my-box",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
    };

    try expect(host.refreshBlockedHosts());
    try expectEqual(@as(u32, 2), router.menu_model.counts.blocked_hosts);

    // A stale summary must not stomp the locally decremented approval counters.
    host.recordApprovalResponse(1);
    var stale = worker.summary();
    stale.open_approvals = 5;
    stale.unread_count = 3;
    stale.resync_generation = host.approval_override_generation;
    stale.approval_epoch = host.approval_override_epoch;
    for (0..3) |_| {
        host.applyLiveCounters(stale);
        try expectEqual(@as(u32, 1), bar.open_approvals);
        try expectEqual(@as(u64, 1), osc.open_approvals);
        try expectEqual(@as(u32, 1), router.menu_model.counts.open_approvals);
        try expectEqual(@as(u32, 2), router.menu_model.counts.blocked_hosts);
    }
    // Once the worker resync generation/approval epoch advances, the override clears.
    var fresh = stale;
    fresh.resync_generation += 1;
    fresh.approval_epoch += 1;
    fresh.open_approvals = 1;
    host.applyLiveCounters(fresh);
    try expect(host.approval_override == null);
    try expectEqual(@as(u32, 1), bar.open_approvals);
    try expectEqual(@as(u64, 1), osc.open_approvals);
    try expectEqual(@as(u32, 2), router.menu_model.counts.blocked_hosts);
}

test "session drainLiveEvents drains more than one 32-event batch in a bounded loop" {
    const allocator = std.testing.allocator;
    var lines_buf: [40][160]u8 = undefined;
    var lines: [40][]const u8 = undefined;
    for (0..40) |i| {
        lines[i] = try std.fmt.bufPrint(&lines_buf[i], "{{\"id\":\"e{d}\",\"type\":\"network.blocked\",\"sandbox_name\":\"my-box\",\"data\":{{\"host\":\"batch-{d}.example.com\"}}}}", .{ i, i });
    }
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = "[]" });
    var backend = NoticeTestBackend{ .inner = fake.asBackend(), .events = lines[0..] };
    backend.released.store(40, .release);
    const worker = try sandbox.events.EventWorker.start(allocator, backend.backend(), .{
        .sandbox_name = "my-box",
        .io = std.testing.io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 10,
        .max_backoff_ms = 20,
    });
    defer {
        backend.shutdown.store(true, .release);
        worker.deinit();
    }
    var waited: usize = 0;
    while (waited < 3000 and worker.summary().queue_len < 40) : (waited += 5) {
        sleepMs(5);
    }
    try expect(worker.summary().queue_len >= 40);

    const CountingProvider = struct {
        count: usize = 0,
        fn event(ctx: ?*anyopaque, _: *DialogHost, _: *const sandbox.backend.Event) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.count += 1;
        }
        const vtable = DialogProvider.VTable{ .event = event };
    };
    var counting = CountingProvider{};
    const provider = DialogProvider{ .ctx = &counting, .vtable = &CountingProvider.vtable };
    var dummy_host: DialogHost = undefined;
    const drained = drainLiveEvents(worker, &provider, &dummy_host, null, 0, false);
    try expect(drained >= 40);
    try expectEqual(drained, counting.count);
    try expectEqual(@as(usize, 0), worker.summary().queue_len);
}

test "FLD-REC-001.I7 resolveLocalSbxenvPath skips the -a agent overlay" {
    // @test(FLD-REC-001.I7#d51cac22)
    const overlay = "/tmp/perithek-agent-123.yaml";
    try expectEqualStrings("./sbxenv.yaml", resolveLocalSbxenvPath(&.{"./sbxenv.yaml"}, null));
    try expectEqualStrings("./sbxenv.yaml", resolveLocalSbxenvPath(&.{ "template.yaml", "./sbxenv.yaml" }, null));
    try expectEqualStrings(
        "./sbxenv.yaml",
        resolveLocalSbxenvPath(&.{ "template.yaml", "./sbxenv.yaml", overlay }, overlay),
    );
    try expectEqualStrings("./sbxenv.yaml", resolveLocalSbxenvPath(&.{overlay}, overlay));
    try expectEqualStrings("./sbxenv.yaml", resolveLocalSbxenvPath(&.{}, null));
}

test "FLD-REC-001.I6 E2 session routes recreation retry notice and records exit_with_code" {
    // @test(FLD-REC-001.I6#38d831ed)
    // @test(FLD-REC-001.E2#67917890)
    const allocator = std.testing.allocator;
    const Recorder = struct {
        retries: usize = 0,
        exit_notices: usize = 0,
        last_kind: ?router_mod.NoticeKind = null,
        fn notice(ctx: ?*anyopaque, _: *DialogHost, note: router_mod.Notice) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.last_kind = note.kind;
            switch (note.kind) {
                .recreation_retry => self.retries += 1,
                .exit_nonzero => self.exit_notices += 1,
                else => {},
            }
        }
        const vtable = DialogProvider.VTable{ .notice = notice };
    };
    var recorder = Recorder{};
    const provider = DialogProvider{ .ctx = &recorder, .vtable = &Recorder.vtable };
    var host: DialogHost = undefined;
    host.allocator = allocator;
    host.exit_with_code = null;
    host.manager = null;
    host.env_paths = &.{ "template.yaml", "./sbxenv.yaml" };
    host.cli_name = null;
    host.sbxenv_name = "demo";
    host.local_sbxenv_path = "./sbxenv.yaml";
    host.templates_dir = "/tmp/templates";
    var overlay: OverlayState = undefined;
    overlay.provider = &provider;
    overlay.dialog_host = &host;

    overlay.handleNotice(.{ .kind = .recreation_retry, .dialog_kind = .folders });
    try expectEqual(@as(usize, 1), recorder.retries);
    try expectEqual(router_mod.NoticeKind.recreation_retry, recorder.last_kind.?);
    try expectEqual(@as(?u8, null), host.exit_with_code);

    overlay.handleNotice(.{ .kind = .exit_nonzero, .dialog_kind = .folders });
    try expectEqual(@as(usize, 1), recorder.exit_notices);
    try expectEqual(@as(?u8, 1), host.exit_with_code);
    try expectEqualStrings("template.yaml", host.env_paths[0]);
    try expectEqualStrings("./sbxenv.yaml", host.local_sbxenv_path);
}

test "TUI-NTF-001.I5 session OverlayState.hostHitTest hits visible toast card and status bar hitboxes only" {
    // @test(TUI-NTF-001.I5#4c0ef8a2)
    // @test(TUI-BAR-001.I5#7c76be02)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = "[]" });
    var backend = NoticeTestBackend{ .inner = fake.asBackend(), .events = &.{} };
    const worker = try sandbox.events.EventWorker.start(allocator, backend.backend(), .{
        .sandbox_name = "my-box",
        .io = std.testing.io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 10,
        .max_backoff_ms = 20,
    });
    defer {
        backend.shutdown.store(true, .release);
        worker.deinit();
    }
    var rec = RecordingOscWriter{};
    var ctl = try osc2.Osc2Controller.init(allocator, .{
        .agent = "opencode",
        .sandbox = "my-box",
        .writer = rec.port(),
    });
    defer ctl.deinit();

    var toasts = toast.ToastStack.init(allocator);
    defer toasts.deinit();
    var bar = status_bar.StatusBarRenderer.init(allocator);
    defer bar.deinit();
    var overlay = OverlayState{
        .worker = worker,
        .osc2_ctl = &ctl,
        .toast_stack = &toasts,
        .bar_renderer = &bar,
    };
    const sink = overlay.sink();
    const host_hit = sink.vtable.hostHitTest.?;

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    const win = vaxis.Window{
        .x_off = 0,
        .y_off = 0,
        .parent_x_off = 0,
        .parent_y_off = 0,
        .width = 80,
        .height = 24,
        .screen = &screen,
    };

    toasts.pushBlocked("toast.example.com", 1000);
    try toasts.draw(win, 80, 24, false);
    const rect = toasts.cardAt(0).?.hitbox orelse return error.TestUnexpectedResult;
    try expect(host_hit(sink.ctx, rect.x + 1, rect.y + 1));
    try expect(!host_hit(sink.ctx, rect.x + rect.width, rect.y));
    try expect(!host_hit(sink.ctx, rect.x, rect.y -| 1));

    // Hidden toast cards clear hitboxes.
    try toasts.draw(win, 80, 24, true);
    try expect(!host_hit(sink.ctx, rect.x + 1, rect.y + 1));

    // Status bar approval and unread hitboxes are hit on the bottom row only.
    var bar_state = status_bar.StatusBarState{
        .focus = .agent,
        .sandbox_name = "my-box",
        .agent_name = "opencode",
        .open_approvals = 2,
        .unread_count = 5,
    };
    try bar.drawIntoWindow(win, &bar_state);
    const apr_span = bar.hitboxes.apr orelse return error.TestUnexpectedResult;
    const unread_span = bar.hitboxes.unread orelse return error.TestUnexpectedResult;
    try expect(host_hit(sink.ctx, apr_span.start, bar.hitboxes.row));
    try expect(host_hit(sink.ctx, apr_span.end - 1, bar.hitboxes.row));
    try expect(host_hit(sink.ctx, unread_span.start, bar.hitboxes.row));
    try expect(!host_hit(sink.ctx, 0, bar.hitboxes.row));
    try expect(!host_hit(sink.ctx, apr_span.start, bar.hitboxes.row - 1));
}

test "TUI-NTF-001.I4 session OverlayState.handleNotice clears toasts on approvals open and recreation" {
    // @test(TUI-NTF-001.I4#5f13f5b9)
    // @test(TUI-NTF-001.I3#350d358e)
    // @test(FLD-REC-001.I6#38d831ed)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = "[]" });
    var backend = NoticeTestBackend{ .inner = fake.asBackend(), .events = &.{} };
    const worker = try sandbox.events.EventWorker.start(allocator, backend.backend(), .{
        .sandbox_name = "my-box",
        .io = std.testing.io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 10,
        .max_backoff_ms = 20,
    });
    defer {
        backend.shutdown.store(true, .release);
        worker.deinit();
    }
    var rec = RecordingOscWriter{};
    var ctl = try osc2.Osc2Controller.init(allocator, .{
        .agent = "opencode",
        .sandbox = "my-box",
        .writer = rec.port(),
    });
    defer ctl.deinit();

    var toasts = toast.ToastStack.init(allocator);
    defer toasts.deinit();
    var overlay = OverlayState{
        .worker = worker,
        .osc2_ctl = &ctl,
        .toast_stack = &toasts,
    };

    toasts.pushApproval("apr-1", "Allow network access");
    toasts.pushBlocked("evil.example.com", 1000);
    toasts.pushDiagnostic("daemon offline", 1000);
    overlay.handleNotice(.{ .kind = .dialog_opened, .dialog_kind = .approvals });
    try expect(ctl.dialog_open);
    try expectEqual(@as(usize, 1), toasts.visibleCount());
    try expect(toasts.cardAt(0).?.kind == .diagnostic);

    toasts.pushApproval("apr-2", "Allow network access");
    toasts.pushBlocked("evil2.example.com", 1100);
    const gen_before = worker.summary().resync_generation;
    overlay.handleNotice(.{ .kind = .recreation_started, .dialog_kind = .folders });
    try expectEqual(gen_before, overlay.recreation_base_generation.?);
    try expectEqual(@as(usize, 0), toasts.visibleCount());
    overlay.handleNotice(.{ .kind = .dialog_closed, .dialog_kind = .approvals });
    try expect(!ctl.dialog_open);
}

test "TUI-NTF-001.I2 session drainLiveEvents gates toast creation on startup completion and resolves approvals" {
    // @test(TUI-NTF-001.I2#d0bd8dfa)
    // @test(TUI-NTF-001.I3#350d358e)
    const allocator = std.testing.allocator;
    const event_lines = [_][]const u8{
        "{\"id\":\"e1\",\"type\":\"network.blocked\",\"sandbox_name\":\"my-box\",\"data\":{\"host\":\"dup.example.com\"}}",
        "{\"id\":\"e2\",\"type\":\"network.blocked\",\"sandbox_name\":\"my-box\",\"data\":{\"host\":\"dup.example.com\"}}",
        "{\"id\":\"e3\",\"type\":\"network.blocked\",\"sandbox_name\":\"my-box\",\"data\":{\"host\":\"other.example.com\"}}",
        "{\"id\":\"keep-apr\",\"type\":\"approval.resolved\",\"sandbox_name\":\"my-box\"}",
    };
    const CountingProvider = struct {
        count: usize = 0,
        fn event(ctx: ?*anyopaque, _: *DialogHost, _: *const sandbox.backend.Event) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.count += 1;
        }
        const vtable = DialogProvider.VTable{ .event = event };
    };

    // Disabled: events forward to provider but spawn no toasts and resolve no approvals.
    {
        var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = "[]" });
        var backend = NoticeTestBackend{ .inner = fake.asBackend(), .events = event_lines[0..] };
        backend.released.store(event_lines.len, .release);
        const worker = try sandbox.events.EventWorker.start(allocator, backend.backend(), .{
            .sandbox_name = "my-box",
            .io = std.testing.io,
            .stream_mode = .backend_vtable,
            .initial_backoff_ms = 10,
            .max_backoff_ms = 20,
        });
        defer {
            backend.shutdown.store(true, .release);
            worker.deinit();
        }
        var waited: usize = 0;
        while (waited < 3000 and worker.summary().queue_len < event_lines.len) : (waited += 5) {
            sleepMs(5);
        }
        try expect(worker.summary().queue_len >= event_lines.len);

        var counting = CountingProvider{};
        const provider = DialogProvider{ .ctx = &counting, .vtable = &CountingProvider.vtable };
        var toasts = toast.ToastStack.init(allocator);
        defer toasts.deinit();
        toasts.pushApproval("keep-apr", "Allow network access");
        var dummy_host: DialogHost = undefined;
        const drained = drainLiveEvents(worker, &provider, &dummy_host, &toasts, 1000, false);
        try expect(drained >= event_lines.len);
        try expectEqual(drained, counting.count);
        try expectEqual(@as(usize, 1), toasts.visibleCount());
        try expect(toasts.cardAt(0).?.kind == .approval);
    }

    // Enabled: deduplicates blocked hosts and resolves approval cards on close events.
    {
        var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = "[]" });
        var backend = NoticeTestBackend{ .inner = fake.asBackend(), .events = event_lines[0..] };
        backend.released.store(event_lines.len, .release);
        const worker = try sandbox.events.EventWorker.start(allocator, backend.backend(), .{
            .sandbox_name = "my-box",
            .io = std.testing.io,
            .stream_mode = .backend_vtable,
            .initial_backoff_ms = 10,
            .max_backoff_ms = 20,
        });
        defer {
            backend.shutdown.store(true, .release);
            worker.deinit();
        }
        var waited: usize = 0;
        while (waited < 3000 and worker.summary().queue_len < event_lines.len) : (waited += 5) {
            sleepMs(5);
        }
        try expect(worker.summary().queue_len >= event_lines.len);

        var counting = CountingProvider{};
        const provider = DialogProvider{ .ctx = &counting, .vtable = &CountingProvider.vtable };
        var toasts = toast.ToastStack.init(allocator);
        defer toasts.deinit();
        toasts.pushApproval("keep-apr", "Allow network access");
        var dummy_host: DialogHost = undefined;
        const drained = drainLiveEvents(worker, &provider, &dummy_host, &toasts, 1000, true);
        try expect(drained >= event_lines.len);
        try expectEqual(drained, counting.count);
        try expectEqual(@as(usize, 2), toasts.visibleCount());
        var dup_count: ?u32 = null;
        var other_seen = false;
        for (0..toasts.visibleCount()) |idx| {
            const card = toasts.cardAt(idx).?;
            try expect(card.kind == .blocked);
            if (std.mem.eql(u8, card.host(), "dup.example.com")) dup_count = card.count;
            if (std.mem.eql(u8, card.host(), "other.example.com")) other_seen = true;
        }
        try expectEqual(@as(?u32, 2), dup_count);
        try expect(other_seen);
    }
}

test "TUI-THM-001.I2 S1 E1 auto scheme follows Mode 2031 and OSC 11 live reports" {
    // @test(TUI-THM-001.I2#bdf1a17a)
    // @test(TUI-THM-001.S1#b90d5c25)
    // @test(TUI-THM-001.E1#9fe77cd1)
    const allocator = std.testing.allocator;
    const previous = tokens.activeTheme();
    defer tokens.setActiveTheme(previous);
    tokens.setActiveThemeId(.auto, .dark);

    var osc_writer = RecordingOscWriter{};
    var osc = try osc2.Osc2Controller.init(allocator, .{
        .agent = "agent",
        .sandbox = "my-box",
        .writer = osc_writer.port(),
    });
    defer osc.deinit();
    var overlay = OverlayState{
        .worker = undefined,
        .osc2_ctl = &osc,
        .configured_theme = .auto,
        .detected_scheme = .dark,
    };
    defer overlay.deinit();
    var router = try router_mod.Router.init(allocator, .{
        .terminal = .{ .ctx = null, .vtable = &ProviderTestPort.vtable },
        .overlay = overlay.sink(),
    });
    defer router.deinit();

    // Mode 2031 / CSI ?997n light -> built-in light palette immediately.
    const light_summary = try router.feedHostBytes("\x1b[?997;2n");
    try expectEqual(@as(usize, 1), light_summary.events_handled);
    try expectEqual(tokens.ColorScheme.light, overlay.detected_scheme);
    try expectEqual(tokens.light_theme, tokens.activeTheme());
    try expectEqual(tokens.light_theme, tokens.resolveTheme(.auto, overlay.detected_scheme));
    try expect(tokens.light_theme.surface_bar.eql(tokens.light_theme.surface_panel) == false);

    // Live switch back to dark.
    _ = try router.feedHostBytes("\x1b[?997;1n");
    try expectEqual(tokens.dark_theme, tokens.activeTheme());

    // OSC 11 background query response: white -> light, black -> dark.
    _ = try router.feedHostBytes("\x1b]11;rgb:ffff/ffff/ffff\x1b\\");
    try expectEqual(tokens.ColorScheme.light, overlay.detected_scheme);
    try expectEqual(tokens.light_theme, tokens.activeTheme());
    _ = try router.feedHostBytes("\x1b]11;rgb:0000/0000/0000\x07");
    try expectEqual(tokens.ColorScheme.dark, overlay.detected_scheme);
    try expectEqual(tokens.dark_theme, tokens.activeTheme());

    // A configured concrete theme ignores live auto updates.
    overlay.configured_theme = .dark;
    tokens.setActiveTheme(tokens.dark_theme);
    _ = try router.feedHostBytes("\x1b[?997;2n");
    try expectEqual(tokens.ColorScheme.light, overlay.detected_scheme);
    try expectEqual(tokens.dark_theme, tokens.activeTheme());

    // Absent/malformed COLORFGBG falls back deterministically to dark.
    try expectEqual(tokens.ColorScheme.dark, tokens.detectFromColorFgBg(""));
    try expectEqual(tokens.ColorScheme.dark, tokens.detectFromColorFgBg("not-valid"));
}

test "TUI-THM-001.I5 S2 S3 Alt+H t live-previews, Enter persists, Esc reverts with zero writes" {
    // @test(TUI-THM-001.I5#b87b9d7a)
    // @test(TUI-THM-001.S2#fabff756)
    // @test(TUI-THM-001.S3#c3fdfdf1)
    const allocator = std.testing.allocator;
    const previous = tokens.activeTheme();
    defer tokens.setActiveTheme(previous);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "perithek");
    const base = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer allocator.free(base);
    const path = try std.fmt.allocPrint(allocator, "{s}/perithek/config.json", .{base});
    defer allocator.free(path);
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "perithek/config.json",
        .data = "{\"bell_alert\":true,\"theme\":\"dark\"}",
    });

    tokens.setActiveThemeId(.dark, .dark);
    var dummy_worker: sandbox.events.EventWorker = undefined;
    var osc_writer = RecordingOscWriter{};
    var osc = try osc2.Osc2Controller.init(allocator, .{
        .agent = "agent",
        .sandbox = "my-box",
        .writer = osc_writer.port(),
    });
    defer osc.deinit();
    var overlay = OverlayState{
        .worker = &dummy_worker,
        .osc2_ctl = &osc,
        .configured_theme = .dark,
        .detected_scheme = .dark,
    };
    defer overlay.deinit();
    const VmPort = struct {
        fn hasVm(_: ?*anyopaque) bool {
            return true;
        }
        const vtable = router_mod.TerminalPort.VTable{
            .writeInput = ProviderTestPort.writeInput,
            .writePaste = ProviderTestPort.writePaste,
            .mouse = ProviderTestPort.mouse,
            .scrollShortcut = ProviderTestPort.scrollShortcut,
            .toggleGuest = ProviderTestPort.toggleGuest,
            .syncFocus = ProviderTestPort.syncFocus,
            .pollLifecycle = ProviderTestPort.pollLifecycle,
            .hasVm = hasVm,
            .hasAgent = ProviderTestPort.hasAgent,
        };
    };
    var router = try router_mod.Router.init(allocator, .{
        .terminal = .{ .ctx = null, .vtable = &VmPort.vtable },
        .overlay = overlay.sink(),
    });
    defer router.deinit();
    var bar = status_bar.StatusBarState{};
    var host = DialogHost{
        .allocator = allocator,
        .backend = undefined,
        .worker = &dummy_worker,
        .sandbox_name = "my-box",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
        .io = std.testing.io,
        .config_path = path,
    };
    overlay.dialog_host = &host;

    // Alt+H then t opens the Theme modal.
    _ = try router.handleKey(.{ .codepoint = 'm', .mods = .{ .alt = true } });
    try expect(router.currentFocus() == .menu);
    _ = try router.handleKey(.{ .codepoint = 't' });
    try expect(router.currentFocus() == .dialog);
    try expectEqual(focus.DialogKind.theme, router.focus.dialog.?.kind);
    try expect(overlay.theme_dialog != null);
    try expectEqual(tokens.ThemeId.dark, overlay.theme_dialog.?.selectedId());

    // j/k live-preview across panels; Enter selects catppuccin-latte and persists atomically.
    _ = try router.handleKey(.{ .codepoint = 'j' });
    try expectEqual(tokens.light_theme, tokens.activeTheme());
    {
        var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 72, .x_pixel = 0, .y_pixel = 0 });
        defer screen.deinit(allocator);
        const win = vaxis.Window{
            .x_off = 0,
            .y_off = 0,
            .parent_x_off = 0,
            .parent_y_off = 0,
            .width = screen.width,
            .height = screen.height,
            .screen = &screen,
        };
        try expect(overlay.drawThemeDialog(&host, win, .theme));
    }
    _ = try router.handleKey(.{ .codepoint = 'j' });
    _ = try router.handleKey(.{ .codepoint = 'j' });
    try expectEqual(tokens.ThemeId.catppuccin_latte, overlay.theme_dialog.?.selectedId());
    try expectEqual(tokens.catppuccin_latte_theme, tokens.activeTheme());
    _ = try router.handleKey(.{ .codepoint = vaxis.Key.enter });
    try expect(router.currentFocus() == .agent);
    try expect(overlay.theme_dialog == null);
    try expectEqual(tokens.ThemeId.catppuccin_latte, overlay.configured_theme);
    try expectEqual(tokens.catppuccin_latte_theme, tokens.activeTheme());
    const saved = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(4096));
    defer allocator.free(saved);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, saved, .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("catppuccin-latte", parsed.value.object.get("theme").?.string);
    try expect(parsed.value.object.get("bell_alert").?.bool);

    // Open from VM, preview another theme, Esc reverts and returns focus to VM.
    _ = try router.handleKey(.{ .codepoint = 'i', .mods = .{ .alt = true } });
    try expect(router.currentFocus() == .vm);
    _ = try router.handleKey(.{ .codepoint = 'm', .mods = .{ .alt = true } });
    _ = try router.handleKey(.{ .codepoint = 't' });
    try expect(router.currentFocus() == .dialog);
    _ = try router.handleKey(.{ .codepoint = 'j' });
    try expectEqual(tokens.tokyo_night_theme, tokens.activeTheme());
    _ = try router.handleKey(.{ .codepoint = vaxis.Key.escape });
    try expect(router.currentFocus() == .vm);
    try expect(overlay.theme_dialog == null);
    try expectEqual(tokens.catppuccin_latte_theme, tokens.activeTheme());
    const unchanged = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(4096));
    defer allocator.free(unchanged);
    try std.testing.expectEqualStrings(saved, unchanged);
}

test "TUI-BAR-001.I6 non-blocking VM stats poller updates, clears offline/recreating, and joins cleanly" {
    // @test(TUI-BAR-001.I6#77931dc0)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{});
    var poller = VmStatsPoller.init(allocator, fake.asBackend(), "claude-demo");
    defer poller.deinit();
    poller.interval_ms = 0;
    try expectEqualStrings("claude-demo", poller.sandboxName());
    try expect(poller.update(1000, false, false) == null);
    try expect(poller.thread != null);
    var waited: usize = 0;
    while (waited < 1000) : (waited += 2) {
        if (poller.done.load(.acquire)) break;
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    try expect(poller.done.load(.acquire));
    const sample = poller.update(1000, false, false);
    try expect(sample != null);
    try expectEqual(@as(u64, 500 * 1024), sample.?.mem_used_bytes);
    try expectEqual(@as(u64, 1000 * 1024), sample.?.mem_total_bytes);
    try expectEqual(@as(usize, 1), fake.vm_stats_calls);
    try expectEqualStrings("claude-demo", fake.lastSandbox());

    // Offline clears stats and cancels in-flight results.
    try expect(poller.update(2000, true, false) == null);
    try expect(poller.update(2000, false, true) == null);
    try expect(poller.update(2000, false, false) == null);
    var recovered: ?status_bar.VmStats = null;
    var attempts: usize = 0;
    while (attempts < 100 and recovered == null) : (attempts += 1) {
        waited = 0;
        while (waited < 1000) : (waited += 2) {
            if (poller.done.load(.acquire)) break;
            std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
        }
        recovered = poller.update(2001, false, false);
    }
    try expect(recovered != null);
}
