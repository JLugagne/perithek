const std = @import("std");
const vaxis = @import("vaxis");
const security = @import("security");
const config = @import("config");
const sandbox = @import("sandbox");
const terminal = @import("terminal");
const tui = @import("tui");
const folders = @import("folders");
const network = @import("network");
const secrets = @import("secrets");
const skills = @import("skills");

const Allocator = std.mem.Allocator;
const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectEqualStrings = std.testing.expectEqualStrings;
const expectError = std.testing.expectError;
const io = std.testing.io;

comptime {
    if (!security.secret_buf.isSafeOptimizeMode(@import("builtin").mode)) {
        @compileError("integration suite requires Debug or ReleaseSafe optimize mode");
    }
}

fn readFixture(allocator: Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(1024 * 1024));
}

fn readFile(allocator: Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(1024 * 1024));
}

fn testAbsPath(tmp: *std.testing.TmpDir, allocator: Allocator, sub: []const u8) ![]u8 {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(io, &buf);
    if (sub.len == 0) return allocator.dupe(u8, buf[0..n]);
    return std.fmt.allocPrint(allocator, "{s}/{s}", .{ buf[0..n], sub });
}

fn replaceAllOwned(allocator: Allocator, input: []const u8, needle: []const u8, replacement: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < input.len) {
        if (std.mem.indexOf(u8, input[i..], needle)) |rel| {
            const pos = i + rel;
            try out.appendSlice(allocator, input[i..pos]);
            try out.appendSlice(allocator, replacement);
            i = pos + needle.len;
        } else {
            try out.appendSlice(allocator, input[i..]);
            break;
        }
    }
    return out.toOwnedSlice(allocator);
}

fn sleepMs(ms: u64) void {
    std.Io.sleep(io, std.Io.Duration.fromMilliseconds(@intCast(ms)), .awake) catch {};
}

fn setSlice(dest: []u8, len: *usize, value: []const u8) bool {
    if (value.len > dest.len) return false;
    @memcpy(dest[0..value.len], value);
    len.* = value.len;
    return true;
}

fn rootWindow(screen: *vaxis.Screen) vaxis.Window {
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

fn screenText(allocator: Allocator, screen: *vaxis.Screen) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (0..screen.height) |row| {
        for (0..screen.width) |col| {
            const cell = screen.readCell(@intCast(col), @intCast(row)).?;
            try out.appendSlice(allocator, cell.char.grapheme);
        }
        try out.append(allocator, '\n');
    }
    return out.toOwnedSlice(allocator);
}

fn expectCellSafe(grapheme: []const u8) !void {
    try expect(std.unicode.utf8ValidateSlice(grapheme));
    try expect(std.mem.indexOfScalar(u8, grapheme, 0x1b) == null);
    try expect(std.mem.indexOfScalar(u8, grapheme, 0x07) == null);
    try expect(std.mem.indexOfScalar(u8, grapheme, '\n') == null);
    try expect(std.mem.indexOfScalar(u8, grapheme, '\r') == null);
    try expect(std.mem.indexOf(u8, grapheme, "\u{202E}") == null);
    try expect(std.mem.indexOf(u8, grapheme, "hijack") == null);
}

fn expectScreenSafe(screen: *vaxis.Screen) !void {
    for (0..screen.height) |row| {
        for (0..screen.width) |col| {
            const cell = screen.readCell(@intCast(col), @intCast(row)).?;
            try expectCellSafe(cell.char.grapheme);
        }
    }
}

const RecordingOscWriter = struct {
    buf: [4096]u8 = undefined,
    len: usize = 0,

    fn write(ctx: ?*anyopaque, data: []const u8) tui.osc2.WriteError!void {
        const self: *RecordingOscWriter = @ptrCast(@alignCast(ctx.?));
        if (data.len > self.buf.len - self.len) return error.WriteFailed;
        @memcpy(self.buf[self.len..][0..data.len], data);
        self.len += data.len;
    }

    fn port(self: *RecordingOscWriter) tui.osc2.Writer {
        return .{ .ctx = self, .writeFn = write };
    }

    fn bytes(self: *const RecordingOscWriter) []const u8 {
        return self.buf[0..self.len];
    }

    fn clear(self: *RecordingOscWriter) void {
        self.len = 0;
    }
};

const TestTerminalPort = struct {
    writes: usize = 0,

    fn from(ctx: ?*anyopaque) *TestTerminalPort {
        return @ptrCast(@alignCast(ctx.?));
    }

    fn writeInput(ctx: ?*anyopaque, _: []const u8) tui.router.PortError!void {
        from(ctx).writes += 1;
    }
    fn writePaste(_: ?*anyopaque, _: []const u8) tui.router.PortError!void {}
    fn mouse(_: ?*anyopaque, _: tui.router.PtyMouseEvent) tui.router.PortError!tui.router.MouseResult {
        return .forwarded;
    }
    fn scrollShortcut(_: ?*anyopaque, _: tui.router.ScrollKey, _: bool) bool {
        return true;
    }
    fn toggleGuest(_: ?*anyopaque) tui.router.PortError!void {}
    fn syncFocus(_: ?*anyopaque, _: tui.router.FocusStateView) tui.router.PortError!void {}
    fn pollLifecycle(_: ?*anyopaque) tui.router.PortError!tui.router.LifecycleResult {
        return .{ .kind = .none };
    }
    fn hasVm(_: ?*anyopaque) bool {
        return false;
    }
    fn hasAgent(_: ?*anyopaque) bool {
        return true;
    }

    fn port(self: *TestTerminalPort) tui.router.TerminalPort {
        return .{ .ctx = self, .vtable = &vtable };
    }

    const vtable = tui.router.TerminalPort.VTable{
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

const HostPty = struct {
    master: c_int,
    slave: c_int,

    fn open() !HostPty {
        var m: c_int = -1;
        var s: c_int = -1;
        var ws = std.posix.winsize{ .row = 24, .col = 80, .xpixel = 0, .ypixel = 0 };
        if (openpty(&m, &s, null, null, &ws) != 0) return error.OpenPtyFailed;
        return .{ .master = m, .slave = s };
    }

    fn deinit(self: *HostPty) void {
        _ = std.c.close(self.master);
        _ = std.c.close(self.slave);
        self.master = -1;
        self.slave = -1;
    }
};

extern "c" fn openpty(
    amaster: *c_int,
    aslave: *c_int,
    name: ?[*:0]u8,
    termp: ?*const std.posix.termios,
    winp: ?*const std.posix.winsize,
) c_int;

// ============================================================================
// Journey 1: TRM-IN-001 + TRM-IN-002 (CLI & Shell Init E2E)
// ============================================================================

const LaunchCapture = struct {
    called: bool = false,
    failed: bool = false,
    fresh_sandbox_seen: bool = false,
    had_policy_syncer: bool = false,
    agent_buf: [64]u8 = @splat(0),
    agent_len: usize = 0,
    name_buf: [128]u8 = @splat(0),
    name_len: usize = 0,
    overlay_buf: [std.fs.max_path_bytes]u8 = @splat(0),
    overlay_len: usize = 0,
    overlay_bytes: [512]u8 = @splat(0),
    overlay_bytes_len: usize = 0,
    overlay_mode: u32 = 0,
    env_paths_count: usize = 0,
    env_paths: [4][std.fs.max_path_bytes]u8 = @splat(@splat(0)),
    env_path_lens: [4]usize = @splat(0),
    mounts_count: usize = 0,
    mount_paths: [8][std.fs.max_path_bytes]u8 = @splat(@splat(0)),
    mount_path_lens: [8]usize = @splat(0),

    fn run(ctx: ?*anyopaque, allocator: Allocator, request: terminal.cli.SessionRequest) u8 {
        const self: *LaunchCapture = @ptrCast(@alignCast(ctx.?));
        self.called = true;
        self.fresh_sandbox_seen = request.fresh_sandbox;
        self.had_policy_syncer = request.policy_syncer != null;
        if (request.fresh_sandbox) {
            if (request.policy_syncer) |syncer| {
                syncer.vtable.sync(syncer.ctx, allocator, .{
                    .io = request.io,
                    .backend = request.backend,
                    .sandbox_name = request.plan.resolved_name.slice(),
                    .local_path = request.local_path,
                    .templates_dir = request.host_config.templates_dir,
                });
            }
        }
        if (!setSlice(&self.agent_buf, &self.agent_len, request.plan.resolved_agent)) self.failed = true;
        if (!setSlice(&self.name_buf, &self.name_len, request.plan.resolved_name.slice())) self.failed = true;
        if (request.plan.overlay_path) |overlay| {
            if (!setSlice(&self.overlay_buf, &self.overlay_len, overlay)) {
                self.failed = true;
            } else {
                const bytes = std.Io.Dir.cwd().readFileAlloc(io, overlay, allocator, .limited(512)) catch {
                    self.failed = true;
                    return 0;
                };
                defer allocator.free(bytes);
                if (!setSlice(&self.overlay_bytes, &self.overlay_bytes_len, bytes)) self.failed = true;
                const st = std.Io.Dir.cwd().statFile(io, overlay, .{}) catch {
                    self.failed = true;
                    return 0;
                };
                self.overlay_mode = st.permissions.toMode() & 0o777;
            }
        }
        self.env_paths_count = @min(request.plan.snapshot.env_paths.len, self.env_paths.len);
        for (request.plan.snapshot.env_paths[0..self.env_paths_count], 0..) |path, idx| {
            if (!setSlice(&self.env_paths[idx], &self.env_path_lens[idx], path)) self.failed = true;
        }
        self.mounts_count = @min(request.plan.snapshot.additional_workspaces.len, self.mount_paths.len);
        for (request.plan.snapshot.additional_workspaces[0..self.mounts_count], 0..) |mount, idx| {
            if (!setSlice(&self.mount_paths[idx], &self.mount_path_lens[idx], mount.path)) self.failed = true;
        }
        return 0;
    }

    fn runner(self: *LaunchCapture) terminal.cli.SessionRunner {
        return .{ .ctx = self, .vtable = &vtable };
    }

    const vtable = terminal.cli.SessionRunner.VTable{ .run = run };

    fn envPath(self: *const LaunchCapture, idx: usize) []const u8 {
        return self.env_paths[idx][0..self.env_path_lens[idx]];
    }

    fn mountPath(self: *const LaunchCapture, idx: usize) []const u8 {
        return self.mount_paths[idx][0..self.mount_path_lens[idx]];
    }
};

fn runCliToFiles(
    allocator: Allocator,
    tmp: *std.testing.TmpDir,
    ctx: terminal.cli.RunContext,
    argv: []const []const u8,
    out_name: []const u8,
    err_name: []const u8,
) !struct { code: u8, out: []u8, err: []u8 } {
    var out_file = try tmp.dir.createFile(io, out_name, .{});
    var err_file = try tmp.dir.createFile(io, err_name, .{});
    var local = ctx;
    local.streams = .{ .stdin_fd = -1, .stdout_fd = out_file.handle, .stderr_fd = err_file.handle };
    const code = terminal.cli.runCli(allocator, local, argv);
    out_file.close(io);
    err_file.close(io);
    const out = try tmp.dir.readFileAlloc(io, out_name, allocator, .limited(1024 * 1024));
    errdefer allocator.free(out);
    const err_text = try tmp.dir.readFileAlloc(io, err_name, allocator, .limited(1024 * 1024));
    return .{ .code = code, .out = out, .err = err_text };
}

test "integration E2E TRM-IN-001 TRM-IN-002 config consumers, dynamic wrappers, and run LaunchPlan" {
    // @integration(TRM-IN-001#f26bec6d)
    // @integration(TRM-IN-002#9157cd1b)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "xdg/perithek");
    try tmp.dir.createDirPath(io, "templates");
    try tmp.dir.createDirPath(io, "inherited");
    try tmp.dir.createDirPath(io, "localmount");
    try tmp.dir.createDirPath(io, "extra");
    try tmp.dir.createDirPath(io, "overlays");

    const root = try testAbsPath(&tmp, allocator, "");
    defer allocator.free(root);
    const xdg_abs = try std.fmt.allocPrint(allocator, "{s}/xdg", .{root});
    defer allocator.free(xdg_abs);
    const templates_dir = try std.fmt.allocPrint(allocator, "{s}/templates", .{root});
    defer allocator.free(templates_dir);
    const inherited_dir = try std.fmt.allocPrint(allocator, "{s}/inherited", .{root});
    defer allocator.free(inherited_dir);
    const localmount_dir = try std.fmt.allocPrint(allocator, "{s}/localmount", .{root});
    defer allocator.free(localmount_dir);
    const extra_dir = try std.fmt.allocPrint(allocator, "{s}/extra", .{root});
    defer allocator.free(extra_dir);
    const overlay_dir = try std.fmt.allocPrint(allocator, "{s}/overlays", .{root});
    defer allocator.free(overlay_dir);
    const template_path = try std.fmt.allocPrint(allocator, "{s}/team.yaml", .{templates_dir});
    defer allocator.free(template_path);
    const local_path = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{root});
    defer allocator.free(local_path);

    const config_json = try std.fmt.allocPrint(
        allocator,
        "{{\"agents\":[\"claude\",\"opencode\",\"vibe\"],\"templates_dir\":\"{s}\"}}",
        .{templates_dir},
    );
    defer allocator.free(config_json);
    try tmp.dir.writeFile(io, .{ .sub_path = "xdg/perithek/config.json", .data = config_json });

    const template_yaml = try std.fmt.allocPrint(
        allocator,
        "schemaVersion: 1\nagent: claude\nworkspace: .\nkits:\n  - go\nsandboxOptions:\n  network: strict\nadditionalWorkspaces:\n  - path: {s}\n    readOnly: true\n",
        .{inherited_dir},
    );
    defer allocator.free(template_yaml);
    try tmp.dir.writeFile(io, .{ .sub_path = "templates/team.yaml", .data = template_yaml });

    const local_yaml = try std.fmt.allocPrint(
        allocator,
        "# perithek-template: team.yaml\nschemaVersion: 1\nname: local-name\nworkspace: .\nsandboxOptions:\n  writableEnvFiles: false\nadditionalWorkspaces:\n  - path: {s}\n    readOnly: true\n",
        .{localmount_dir},
    );
    defer allocator.free(local_yaml);
    try tmp.dir.writeFile(io, .{ .sub_path = "sbxenv.yaml", .data = local_yaml });

    // TRM-IN-002: config.json open-ended "agents" drives dynamic wrappers for all shells.
    const shells = [_]terminal.cli.Shell{ .bash, .zsh, .fish };
    for (shells) |shell| {
        const shell_name: []const u8 = @tagName(shell);
        const out_name = try std.fmt.allocPrint(allocator, "init_{s}.out", .{shell_name});
        defer allocator.free(out_name);
        const err_name = try std.fmt.allocPrint(allocator, "init_{s}.err", .{shell_name});
        defer allocator.free(err_name);
        const argv = [_][]const u8{ "perithek", "init", shell_name };
        const result = try runCliToFiles(
            allocator,
            &tmp,
            .{ .io = io, .env = .{ .xdg_config_home = xdg_abs, .home = "" }, .version = "test" },
            &argv,
            out_name,
            err_name,
        );
        defer allocator.free(result.out);
        defer allocator.free(result.err);
        try expectEqual(@as(u8, 0), result.code);
        try expectEqual(@as(usize, 0), result.err.len);

        const expected_script = try terminal.shell_init.initScriptAlloc(allocator, shell, true, &.{ "claude", "opencode", "vibe" });
        defer allocator.free(expected_script);
        try expectEqualStrings(expected_script, result.out);
        switch (shell) {
            .bash, .zsh => {
                try expect(std.mem.indexOf(u8, result.out, "vibe()") != null);
                try expect(std.mem.indexOf(u8, result.out, "perithek run --agent vibe -- \"$@\"\n") != null);
                try expect(std.mem.indexOf(u8, result.out, "claude()") != null);
                try expect(std.mem.indexOf(u8, result.out, "opencode()") != null);
            },
            .fish => {
                try expect(std.mem.indexOf(u8, result.out, "function vibe\n") != null);
                try expect(std.mem.indexOf(u8, result.out, "perithek run --agent vibe -- $argv\n") != null);
                try expect(std.mem.indexOf(u8, result.out, "function claude\n") != null);
                try expect(std.mem.indexOf(u8, result.out, "function opencode\n") != null);
            },
        }
        try expect(std.mem.indexOf(u8, result.out, "claude opencode vibe") != null);
    }

    // TRM-IN-001: run with real store.envStore() + template_dialog.picker() produces LaunchPlan.
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[]",
        .approvals_json = "[]",
        .policy_ls_json = "{\"rules\":[]}",
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
    });
    var pty = try HostPty.open();
    defer pty.deinit();
    var err_file = try tmp.dir.createFile(io, "run.err", .{});
    var capture = LaunchCapture{};
    const argv = [_][]const u8{ "perithek", "run", "-a", "vibe", "--name", "custom-vibe", "./extra", "--", "--resume" };
    const code = terminal.cli.runCli(allocator, .{
        .io = io,
        .streams = .{ .stdin_fd = pty.slave, .stdout_fd = pty.slave, .stderr_fd = err_file.handle },
        .env = .{ .xdg_config_home = xdg_abs, .home = "" },
        .version = "test",
        .base_dir = tmp.dir,
        .local_path = local_path,
        .temp_dir = overlay_dir,
        .env_store = folders.store.envStore(),
        .template_picker = folders.template_dialog.picker(),
        .backend = fake.asBackend(),
        .session_runner = capture.runner(),
    }, &argv);
    err_file.close(io);
    try expectEqual(@as(u8, 0), code);
    try expect(capture.called);
    try expect(!capture.failed);
    try expectEqualStrings("vibe", capture.agent_buf[0..capture.agent_len]);
    try expectEqualStrings("custom-vibe", capture.name_buf[0..capture.name_len]);
    try expect(capture.overlay_len > 0);
    const overlay_path = capture.overlay_buf[0..capture.overlay_len];
    try expect(std.mem.startsWith(u8, overlay_path, overlay_dir));
    try expectEqualStrings("schemaVersion: \"1\"\nagent: \"vibe\"\n", capture.overlay_bytes[0..capture.overlay_bytes_len]);
    try expectEqual(@as(u32, 0o600), capture.overlay_mode);
    try expectEqual(@as(usize, 3), capture.env_paths_count);
    try expectEqualStrings(template_path, capture.envPath(0));
    try expectEqualStrings(local_path, capture.envPath(1));
    try expectEqualStrings(overlay_path, capture.envPath(2));
    try expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, overlay_path, .{}));

    var saw_inherited = false;
    var saw_local = false;
    var saw_extra = false;
    for (0..capture.mounts_count) |i| {
        const m = capture.mountPath(i);
        if (std.mem.eql(u8, m, inherited_dir)) saw_inherited = true;
        if (std.mem.eql(u8, m, localmount_dir)) saw_local = true;
        if (std.mem.eql(u8, m, extra_dir)) saw_extra = true;
    }
    try expect(saw_inherited);
    try expect(saw_local);
    try expect(saw_extra);

    const local_after = try readFile(allocator, local_path);
    defer allocator.free(local_after);
    try expect(std.mem.startsWith(u8, local_after, "# perithek-template: team.yaml\n"));
    try expect(std.mem.indexOf(u8, local_after, "writableEnvFiles: false") != null);
    try expect(std.mem.indexOf(u8, local_after, extra_dir) != null);
    try expect(std.mem.indexOf(u8, local_after, localmount_dir) != null);
    const template_after = try readFile(allocator, template_path);
    defer allocator.free(template_after);
    try expectEqualStrings(template_yaml, template_after);
}

// ============================================================================
// Journey 2: SBX-IN-001 + TUI-IN-001 + NET-IN-001
// ============================================================================

const StatefulNetworkBackend = struct {
    allocator: Allocator,
    fake: *sandbox.fake_backend.FakeSbxBackend,
    responded_ids: [4][256]u8 = @splat(@splat(0)),
    responded_lens: [4]usize = @splat(0),
    responded_count: usize = 0,
    removed_ids: [8][256]u8 = @splat(@splat(0)),
    removed_lens: [8]usize = @splat(0),
    removed_count: usize = 0,
    conflict_present: bool = true,
    conflict_host: []const u8 = "legacy.example.com",
    conflict_id: []const u8 = "conflict-legacy-deny",

    fn asBackend(self: *StatefulNetworkBackend) sandbox.backend.SbxBackend {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn from(ctx: ?*anyopaque) *StatefulNetworkBackend {
        return @ptrCast(@alignCast(ctx.?));
    }

    fn isResponded(self: *const StatefulNetworkBackend, id: []const u8) bool {
        for (0..self.responded_count) |i| {
            if (std.mem.eql(u8, self.responded_ids[i][0..self.responded_lens[i]], id)) return true;
        }
        return false;
    }

    fn recordResponded(self: *StatefulNetworkBackend, id: []const u8) void {
        if (self.responded_count >= self.responded_ids.len) return;
        _ = setSlice(&self.responded_ids[self.responded_count], &self.responded_lens[self.responded_count], id);
        self.responded_count += 1;
    }

    fn isRemoved(self: *const StatefulNetworkBackend, id: []const u8) bool {
        for (0..self.removed_count) |i| {
            if (std.mem.eql(u8, self.removed_ids[i][0..self.removed_lens[i]], id)) return true;
        }
        return false;
    }

    fn recordRemoved(self: *StatefulNetworkBackend, id: []const u8) void {
        if (self.removed_count >= self.removed_ids.len) return;
        _ = setSlice(&self.removed_ids[self.removed_count], &self.removed_lens[self.removed_count], id);
        self.removed_count += 1;
    }

    fn makeConflictRule(allocator: Allocator, host: []const u8, id: []const u8) !sandbox.backend.PolicyRule {
        const scope_text = try std.fmt.allocPrint(allocator, "sandbox:opencode-perithek", .{});
        errdefer allocator.free(scope_text);
        const applies_text = try allocator.dupe(u8, scope_text);
        errdefer allocator.free(applies_text);
        const id_text = try allocator.dupe(u8, id);
        errdefer allocator.free(id_text);
        const resource_type = try allocator.dupe(u8, "network");
        errdefer allocator.free(resource_type);
        const decision = try allocator.dupe(u8, "deny");
        errdefer allocator.free(decision);
        const status = try allocator.dupe(u8, "active");
        errdefer allocator.free(status);
        const resources = try allocator.alloc([]u8, 1);
        errdefer allocator.free(resources);
        resources[0] = try allocator.dupe(u8, host);
        errdefer allocator.free(resources[0]);
        return .{
            .id = id_text,
            .scope = scope_text,
            .applies_to = applies_text,
            .resource_type = resource_type,
            .decision = decision,
            .resources = resources,
            .editable = true,
            .status = status,
        };
    }

    fn listSandboxes(ctx: *anyopaque, allocator: Allocator) sandbox.backend.Outcome([]sandbox.backend.SandboxInfo) {
        return from(ctx).fake.asBackend().listSandboxes(allocator);
    }
    fn loadNetworkLog(ctx: *anyopaque, allocator: Allocator, sbx: []const u8) sandbox.backend.Outcome([]sandbox.backend.NetworkLogEntry) {
        return from(ctx).fake.asBackend().loadNetworkLog(allocator, sbx);
    }
    fn listPolicies(ctx: *anyopaque, allocator: Allocator, sbx: []const u8) sandbox.backend.Outcome([]sandbox.backend.PolicyRule) {
        const self = from(ctx);
        var items = switch (self.fake.asBackend().listPolicies(allocator, sbx)) {
            .ok => |v| v,
            .err => |e| return .{ .err = e },
        };
        var kept: usize = 0;
        var i: usize = 0;
        while (i < items.len) : (i += 1) {
            const id = items[i].id orelse "";
            if (id.len > 0 and self.isRemoved(id)) {
                items[i].deinit(allocator);
            } else {
                if (kept != i) items[kept] = items[i];
                kept += 1;
            }
        }
        const append_conflict = self.conflict_present and !self.isRemoved(self.conflict_id);
        const total = kept + @as(usize, if (append_conflict) 1 else 0);
        if (total == items.len) return .{ .ok = items };
        if (total == 0) {
            if (items.len > 0) allocator.free(items);
            return .{ .ok = &.{} };
        }
        const out = allocator.alloc(sandbox.backend.PolicyRule, total) catch {
            for (items[0..kept]) |*item| item.deinit(allocator);
            if (items.len > 0) allocator.free(items);
            return .{ .err = .{ .kind = .io_failed } };
        };
        for (items[0..kept], 0..) |item, idx| out[idx] = item;
        if (items.len > 0) allocator.free(items);
        var built = kept;
        if (append_conflict) {
            out[built] = makeConflictRule(allocator, self.conflict_host, self.conflict_id) catch {
                for (out[0..built]) |*item| item.deinit(allocator);
                allocator.free(out);
                return .{ .err = .{ .kind = .io_failed } };
            };
            built += 1;
        }
        return .{ .ok = out[0..built] };
    }
    fn listApprovals(ctx: *anyopaque, allocator: Allocator) sandbox.backend.Outcome([]sandbox.backend.ApprovalRequest) {
        const self = from(ctx);
        var items = switch (self.fake.asBackend().listApprovals(allocator)) {
            .ok => |v| v,
            .err => |e| return .{ .err = e },
        };
        var kept: usize = 0;
        var i: usize = 0;
        while (i < items.len) : (i += 1) {
            if (self.isResponded(items[i].id)) {
                items[i].deinit(allocator);
            } else {
                if (kept != i) items[kept] = items[i];
                kept += 1;
            }
        }
        if (kept == items.len) return .{ .ok = items };
        if (kept == 0) {
            if (items.len > 0) allocator.free(items);
            return .{ .ok = &.{} };
        }
        const out = allocator.alloc(sandbox.backend.ApprovalRequest, kept) catch {
            for (items[0..kept]) |*item| item.deinit(allocator);
            if (items.len > 0) allocator.free(items);
            return .{ .err = .{ .kind = .io_failed } };
        };
        for (items[0..kept], 0..) |item, idx| out[idx] = item;
        if (items.len > 0) allocator.free(items);
        return .{ .ok = out };
    }
    fn respondApproval(ctx: *anyopaque, allocator: Allocator, approval_id: []const u8, option_id: []const u8) sandbox.backend.Outcome(void) {
        const self = from(ctx);
        self.recordResponded(approval_id);
        return self.fake.asBackend().respondApproval(allocator, approval_id, option_id);
    }
    fn listSecrets(ctx: *anyopaque, allocator: Allocator, sbx: []const u8) sandbox.backend.Outcome([]sandbox.backend.SecretEntry) {
        return from(ctx).fake.asBackend().listSecrets(allocator, sbx);
    }
    fn setSecret(ctx: *anyopaque, allocator: Allocator, service: []const u8, options: sandbox.backend.SetSecretOptions, secret: ?*security.secret_buf.DefaultSecretBuffer) sandbox.backend.Outcome(void) {
        return from(ctx).fake.asBackend().setSecret(allocator, service, options, secret);
    }
    fn removeSecret(ctx: *anyopaque, allocator: Allocator, service: []const u8, sbx: []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).fake.asBackend().removeSecret(allocator, service, sbx);
    }
    fn allowNetwork(ctx: *anyopaque, allocator: Allocator, sbx: []const u8, host: []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).fake.asBackend().allowNetwork(allocator, sbx, host);
    }
    fn denyNetwork(ctx: *anyopaque, allocator: Allocator, sbx: []const u8, host: []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).fake.asBackend().denyNetwork(allocator, sbx, host);
    }
    fn removeNetworkRule(ctx: *anyopaque, allocator: Allocator, sbx: []const u8, selector: sandbox.backend.RemoveRuleSelector) sandbox.backend.Outcome(void) {
        const self = from(ctx);
        switch (selector) {
            .id => |id| {
                if (id.len > 0) self.recordRemoved(id);
                if (std.mem.eql(u8, id, self.conflict_id)) self.conflict_present = false;
            },
            .resource => |resource| {
                if (std.mem.eql(u8, resource, self.conflict_host)) self.conflict_present = false;
            },
        }
        return self.fake.asBackend().removeNetworkRule(allocator, sbx, selector);
    }
    fn removeEnvironment(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).fake.asBackend().removeEnvironment(allocator, paths);
    }
    fn runEnvironment(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8, args: []const []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).fake.asBackend().runEnvironment(allocator, paths, args);
    }
    fn execEnvironment(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8, command: []const []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).fake.asBackend().execEnvironment(allocator, paths, command);
    }
    fn streamEvents(ctx: *anyopaque, allocator: Allocator, callback: sandbox.backend.EventCallback) sandbox.backend.Outcome(void) {
        return from(ctx).fake.asBackend().streamEvents(allocator, callback);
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

fn drainWorkerEvents(worker: *sandbox.events.EventWorker, provider: *const tui.session.DialogProvider, host: *tui.session.DialogHost) usize {
    var ev_buf: [32]sandbox.backend.Event = undefined;
    var drained: usize = 0;
    while (true) {
        const count = worker.drainEvents(&ev_buf);
        if (count == 0) break;
        for (ev_buf[0..count]) |*ev| {
            if (provider.vtable.event) |event_fn| event_fn(provider.ctx, host, ev);
            worker.freeEvent(ev);
        }
        drained += count;
        if (count < ev_buf.len) break;
    }
    return drained;
}

test "integration E2E SBX-IN-001 TUI-IN-001 NET-IN-001 live events to approvals, network modal, OSC2 and vaxis" {
    // @integration(SBX-IN-001#96219b70)
    // @integration(TUI-IN-001#16c951b8)
    // @integration(NET-IN-001#94a69b9d)
    const allocator = std.testing.allocator;
    const active = "opencode-perithek";

    const events_raw = try readFixture(allocator, "testdata/sbx/json/events.json");
    defer allocator.free(events_raw);
    const events_json = try replaceAllOwned(allocator, events_raw, "claude-demo", active);
    defer allocator.free(events_json);
    const approvals_raw = try readFixture(allocator, "testdata/sbx/json/real_v054_approval_ls.json");
    defer allocator.free(approvals_raw);
    const approvals_json = try replaceAllOwned(allocator, approvals_raw, "claude-capsilo", active);
    defer allocator.free(approvals_json);
    const policies_json = try readFixture(allocator, "testdata/sbx/json/real_v054_policy_ls.json");
    defer allocator.free(policies_json);
    const log_raw = try readFixture(allocator, "testdata/sbx/json/real_v054_policy_log.json");
    defer allocator.free(log_raw);
    const policy_log_json = try replaceAllOwned(allocator, log_raw, "opencode-capsilo", active);
    defer allocator.free(policy_log_json);

    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"opencode-perithek\",\"agent\":\"claude\",\"status\":\"running\"}]",
        .policy_ls_json = policies_json,
        .policy_log_json = policy_log_json,
        .approvals_json = approvals_json,
        .events_json = events_json,
    });
    var stateful = StatefulNetworkBackend{ .allocator = allocator, .fake = &fake };
    const sx = stateful.asBackend();

    const worker = try sandbox.events.EventWorker.start(allocator, sx, .{
        .sandbox_name = active,
        .io = io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 10,
        .max_backoff_ms = 20,
        .terminate_timeout_ms = 100,
    });
    defer worker.deinit();

    var waited: usize = 0;
    while (waited < 4000) : (waited += 5) {
        const s = worker.summary();
        if (s.initialized and s.resync_generation > 0 and s.queue_len >= 8 and s.open_approvals == 2 and s.unread_count == 2) break;
        sleepMs(5);
    }
    const initial_sum = worker.summary();
    try expect(initial_sum.initialized and initial_sum.resync_generation > 0);
    try expectEqual(@as(usize, 2), initial_sum.open_approvals);
    try expectEqual(@as(u64, 2), initial_sum.unread_count);

    var port = TestTerminalPort{};
    var osc_rec = RecordingOscWriter{};
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{
        .agent = "claude",
        .sandbox = active,
        .writer = osc_rec.port(),
    });
    defer osc.deinit();

    var controller = network.network_dialog.SessionDialogs.init();
    defer controller.deinit();
    var provider = controller.provider();
    const host_shortcut = try config.shortcut.Chord.parse("Ctrl+G");

    var router = try tui.router.Router.init(allocator, .{
        .host_shortcut = host_shortcut,
        .terminal = port.port(),
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();

    var bar = tui.status_bar.StatusBarState{
        .sandbox_name = active,
        .agent_name = "claude",
        .host_shortcut = host_shortcut,
    };
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = sx,
        .worker = worker,
        .sandbox_name = active,
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
    };
    var overlay = tui.session.OverlayState{
        .worker = worker,
        .osc2_ctl = &osc,
        .provider = &provider,
        .dialog_host = &host,
    };
    router.overlay = overlay.sink();

    // Session-loop turn: refresh blocked log badge, drain live events through provider, update counters/OSC2.
    try expect(host.refreshBlockedHosts());
    const drained = drainWorkerEvents(worker, &provider, &host);
    try expect(drained >= 8);
    host.applyLiveCounters(worker.summary());
    try osc.flush();

    var frame = try router.menu_model.render(allocator, 110);
    defer frame.deinit(allocator);
    var row_buf: [512]u8 = undefined;
    const header_row = frame.rowText(0, &row_buf);
    try expect(std.mem.indexOf(u8, header_row, "Perithek") != null);
    try expect(std.mem.indexOf(u8, header_row, "---") == null);
    const approvals_row = frame.rowText(2, &row_buf);
    try expect(std.mem.indexOf(u8, approvals_row, "a  \u{2192}  Approvals & Notifs") != null);
    try expect(std.mem.indexOf(u8, approvals_row, "2 apr") != null);
    try expect(std.mem.indexOf(u8, approvals_row, "2 unread") != null);
    const network_row = frame.rowText(2, &row_buf);
    try expect(std.mem.indexOf(u8, network_row, "n  \u{2192}  Network Policy") != null);
    try expect(std.mem.indexOf(u8, network_row, "5 blocked") != null);

    var status_row = try tui.status_bar.renderRow(allocator, &bar, 110);
    defer status_row.deinit(allocator);
    var status_buf: [512]u8 = undefined;
    const status_text = status_row.rowText(&status_buf);
    try expect(std.mem.indexOf(u8, status_text, "▲ 2 apr") != null);
    try expect(std.mem.indexOf(u8, status_text, "✕ 2 unread") != null);
    try expect(std.mem.indexOf(u8, status_text, "AGENT") != null);
    try expect(std.mem.indexOf(u8, osc_rec.bytes(), "\x1b]2;[!4] perithek · opencode-perithek\x07") != null);
    osc_rec.clear();

    // Open Host Menu with real Ctrl+G byte and enter [a] through feedHostBytes.
    _ = try router.feedHostBytes("\x07");
    try expectEqual(tui.focus.Focus.menu, router.currentFocus());
    _ = try router.feedHostBytes("a");
    try expectEqual(tui.focus.Focus.dialog, router.currentFocus());
    try expectEqual(tui.focus.DialogKind.approvals, router.focus.dialog.?.kind);
    try expect(controller.notifs != null);
    try expectEqual(@as(usize, 2), controller.notifs.?.approvals.count());
    try expectEqual(@as(u32, 2), bar.open_approvals);
    try expectEqual(@as(u64, 2), osc.open_approvals);
    try expectEqual(@as(u64, 0), worker.summary().unread_count);

    // Render approvals dialog into real vaxis.Screen and assert safe cells.
    {
        var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
        defer screen.deinit(allocator);
        try expect(provider.vtable.draw.?(provider.ctx, &host, rootWindow(&screen), .approvals));
        try expectScreenSafe(&screen);
    }

    // Answer approval with y: immediate counter persistence with stale-summary guard (NET-APR-001.I5).
    _ = try router.feedHostBytes("y");
    try expectEqual(@as(usize, 1), controller.notifs.?.approvals.count());
    try expectEqual(@as(usize, 1), fake.approval_responses);
    try expectEqualStrings("network:2hrQoMx5hLYKdB3or_fuTFc90I944eusLpUJ90LWje0", fake.lastApprovalId());
    try expectEqualStrings("allow", fake.lastOptionId());
    try expectEqual(@as(u32, 1), bar.open_approvals);
    try expectEqual(@as(u64, 1), osc.open_approvals);
    try expectEqual(@as(u32, 1), router.menu_model.counts.open_approvals);
    var stale = worker.summary();
    stale.open_approvals = 2;
    stale.resync_generation = host.approval_override_generation;
    stale.approval_epoch = host.approval_override_epoch;
    for (0..3) |_| {
        host.applyLiveCounters(stale);
        try expectEqual(@as(u32, 1), bar.open_approvals);
        try expectEqual(@as(u64, 1), osc.open_approvals);
        try expectEqual(@as(u32, 1), router.menu_model.counts.open_approvals);
    }
    waited = 0;
    while (waited < 3000) : (waited += 5) {
        const s = worker.summary();
        host.applyLiveCounters(s);
        if (s.open_approvals == 1 and bar.open_approvals == 1 and osc.open_approvals == 1) break;
        sleepMs(5);
    }
    try expectEqual(@as(usize, 1), worker.summary().open_approvals);
    try expectEqual(@as(u32, 1), bar.open_approvals);
    try osc.flush();
    try expect(std.mem.indexOf(u8, osc_rec.bytes(), "perithek · opencode-perithek") != null);
    osc_rec.clear();

    // Feed quick-allow blocked host through conflict confirmation.
    _ = try router.feedHostBytes("\t");
    try expectEqual(network.notifs_dialog.Section.feed, controller.notifs.?.section);
    try expectEqual(@as(usize, 2), controller.notifs.?.feed.len);
    try expectEqualStrings("legacy.example.com", controller.notifs.?.feed.entryAt(0).?.text());
    _ = try router.feedHostBytes("a");
    try expectEqual(tui.focus.DialogLayer.confirm, router.focus.dialog.?.layer);
    try expect(controller.pending_quick_host != null);
    try expectEqual(@as(usize, 0), fake.allow_calls);
    try expectEqual(@as(usize, 0), fake.rule_removals);
    _ = try router.feedHostBytes("y");
    try expectEqual(tui.focus.DialogLayer.root, router.focus.dialog.?.layer);
    try expectEqual(@as(usize, 1), fake.rule_removals);
    try expectEqual(@as(usize, 1), fake.allow_calls);
    try expectEqualStrings("legacy.example.com", fake.lastHost());

    // Shift+D clears all notifications.
    _ = try router.feedHostBytes("\x1b[100:68;2;68u");
    try expectEqual(@as(usize, 0), controller.notifs.?.feed.len);

    // Close [a], open Host Menu with Ctrl+G, open [n].
    _ = try router.feedHostBytes("\x1b");
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());
    _ = try router.feedHostBytes("\x07");
    try expectEqual(tui.focus.Focus.menu, router.currentFocus());
    _ = try router.feedHostBytes("n");
    try expectEqual(tui.focus.Focus.dialog, router.currentFocus());
    try expectEqual(tui.focus.DialogKind.network, router.focus.dialog.?.kind);
    try expect(controller.network != null);
    const net = &controller.network.?;
    try expectEqual(@as(u32, 3), router.menu_model.counts.blocked_hosts);

    // default-deny-all must not falsely shadow sandbox allow rules.
    try expect(!network.policy.isShadowedByOuterDeny(net.rules, "api.anthropic.com:443"));
    var saw_kit = false;
    var saw_global_deny = false;
    var kit_index: ?usize = null;
    var global_index: ?usize = null;
    var added_index: ?usize = null;
    for (net.rules, 0..) |*rule, idx| {
        if (rule.provenance) |prov| {
            if (prov.created_via) |via| {
                if (std.mem.eql(u8, via, "provisioned")) {
                    saw_kit = true;
                    kit_index = idx;
                }
            }
        }
        if (rule.id) |id| {
            if (std.mem.eql(u8, id, "default-deny-all")) {
                saw_global_deny = true;
                global_index = idx;
            }
        }
        if (rule.editable and std.mem.eql(u8, rule.resource_type, "network")) {
            if (added_index == null) added_index = idx;
        }
    }
    try expect(saw_kit);
    try expect(saw_global_deny);
    try expect(added_index != null);

    // Rules section: refuse kit/global removals, confirm removable sandbox rule.
    _ = try router.feedHostBytes("\t");
    try expectEqual(network.network_dialog.Section.rules, net.section);
    net.selected_rule = kit_index.?;
    const removals_before_refuse = fake.rule_removals;
    _ = try router.feedHostBytes("r");
    try expectEqual(tui.focus.DialogLayer.root, router.focus.dialog.?.layer);
    try expect(std.mem.indexOf(u8, net.inlineError().?, "kit") != null);
    try expectEqual(removals_before_refuse, fake.rule_removals);
    net.selected_rule = global_index.?;
    _ = try router.feedHostBytes("r");
    try expectEqual(tui.focus.DialogLayer.root, router.focus.dialog.?.layer);
    try expect(std.mem.indexOf(u8, net.inlineError().?, "global") != null);
    try expectEqual(removals_before_refuse, fake.rule_removals);
    net.selected_rule = added_index.?;
    _ = try router.feedHostBytes("r");
    try expectEqual(tui.focus.DialogLayer.confirm, router.focus.dialog.?.layer);
    _ = try router.feedHostBytes("n");
    try expectEqual(tui.focus.DialogLayer.root, router.focus.dialog.?.layer);
    try expectEqual(removals_before_refuse, fake.rule_removals);
    net.selected_rule = added_index.?;
    _ = try router.feedHostBytes("r");
    _ = try router.feedHostBytes("y");
    try expectEqual(tui.focus.DialogLayer.root, router.focus.dialog.?.layer);
    try expectEqual(removals_before_refuse + 1, fake.rule_removals);

    // Allow then deny a sandbox connection selected from the real policy log fixture.
    // Deny conflicts with the remaining wildcard sandbox allow rule and resolves via confirm.
    _ = try router.feedHostBytes("\t\t");
    try expectEqual(network.network_dialog.Section.connections, net.section);
    _ = try router.feedHostBytes("f");
    try expectEqual(network.network_dialog.ConnectionFilter.blocked, net.filter);
    _ = try router.feedHostBytes("a");
    try expectEqual(@as(usize, 2), fake.allow_calls);
    try expect(std.mem.indexOf(u8, fake.lastHost(), "perdu.com") != null);
    const removals_before_deny = fake.rule_removals;
    _ = try router.feedHostBytes("b");
    try expectEqual(tui.focus.DialogLayer.confirm, router.focus.dialog.?.layer);
    try expectEqual(@as(usize, 0), fake.deny_calls);
    try expectEqual(removals_before_deny, fake.rule_removals);
    _ = try router.feedHostBytes("y");
    try expectEqual(tui.focus.DialogLayer.root, router.focus.dialog.?.layer);
    try expectEqual(@as(usize, 1), fake.deny_calls);
    try expectEqual(removals_before_deny + 1, fake.rule_removals);
    try expect(std.mem.indexOf(u8, fake.lastHost(), "perdu.com") != null);

    // Render Network modal Active Rules tab into real vaxis.Screen: no shadow warning,
    // compact scope/decision/resource formatting (no noisy rule IDs), no escape/sentinel leaks.
    _ = try router.feedHostBytes("\t");
    try expectEqual(network.network_dialog.Section.rules, net.section);
    {
        var screen = try vaxis.Screen.init(allocator, .{ .rows = 30, .cols = 110, .x_pixel = 0, .y_pixel = 0 });
        defer screen.deinit(allocator);
        try expect(provider.vtable.draw.?(provider.ctx, &host, rootWindow(&screen), .network));
        try expectScreenSafe(&screen);
        const text = try screenText(allocator, &screen);
        defer allocator.free(text);
        try expect(std.mem.indexOf(u8, text, "[!] shadowed") == null);
        try expect(std.mem.indexOf(u8, text, "shadowed") == null);
        try expect(std.mem.indexOf(u8, text, "[global] DENY") != null);
        try expect(std.mem.indexOf(u8, text, "**") != null);
    }

    // Close network dialog, focus returns to AGENT, zero external process launches.
    _ = try router.feedHostBytes("\x1b");
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());
    try expectEqual(@as(usize, 0), fake.process_launches);
}

// ============================================================================
// Journey 3: CRT-IN-001 + FLD-IN-001
// ============================================================================

const StatefulSecretsBackend = struct {
    const Dynamic = struct {
        active: bool = false,
        name_buf: [64]u8 = @splat(0),
        name_len: usize = 0,
        kind_buf: [16]u8 = @splat(0),
        kind_len: usize = 0,
        source_buf: [512]u8 = @splat(0),
        source_len: usize = 0,
        refresh_buf: [32]u8 = @splat(0),
        refresh_len: usize = 0,
        scope_buf: [128]u8 = @splat(0),
        scope_len: usize = 0,
    };

    allocator: Allocator,
    fake: *sandbox.fake_backend.FakeSbxBackend,
    dynamic: [8]Dynamic = @splat(Dynamic{}),
    last_service_buf: [128]u8 = @splat(0),
    last_service_len: usize = 0,
    last_sandbox_buf: [128]u8 = @splat(0),
    last_sandbox_len: usize = 0,
    last_command_buf: [512]u8 = @splat(0),
    last_command_len: usize = 0,
    last_refresh_buf: [32]u8 = @splat(0),
    last_refresh_len: usize = 0,
    last_secret_buf: [128]u8 = @splat(0),
    last_secret_len: usize = 0,
    had_secret: bool = false,
    last_force: bool = false,

    fn asBackend(self: *StatefulSecretsBackend) sandbox.backend.SbxBackend {
        return .{ .ctx = self, .vtable = &vtable };
    }
    fn from(ctx: ?*anyopaque) *StatefulSecretsBackend {
        return @ptrCast(@alignCast(ctx.?));
    }
    fn lastService(self: *const StatefulSecretsBackend) []const u8 {
        return self.last_service_buf[0..self.last_service_len];
    }
    fn lastCommand(self: *const StatefulSecretsBackend) []const u8 {
        return self.last_command_buf[0..self.last_command_len];
    }
    fn lastRefresh(self: *const StatefulSecretsBackend) []const u8 {
        return self.last_refresh_buf[0..self.last_refresh_len];
    }
    fn lastSecret(self: *const StatefulSecretsBackend) []const u8 {
        return self.last_secret_buf[0..self.last_secret_len];
    }

    fn upsertDynamic(self: *StatefulSecretsBackend, name: []const u8, kind: []const u8, source: []const u8, refresh: []const u8, scope: []const u8) void {
        var slot: ?*Dynamic = null;
        for (&self.dynamic) |*entry| {
            if (entry.active and std.mem.eql(u8, entry.name_buf[0..entry.name_len], name)) {
                slot = entry;
                break;
            }
        }
        if (slot == null) {
            for (&self.dynamic) |*entry| {
                if (!entry.active) {
                    entry.active = true;
                    slot = entry;
                    break;
                }
            }
        }
        const entry = slot orelse return;
        _ = setSlice(&entry.name_buf, &entry.name_len, name);
        _ = setSlice(&entry.kind_buf, &entry.kind_len, kind);
        _ = setSlice(&entry.source_buf, &entry.source_len, source);
        _ = setSlice(&entry.refresh_buf, &entry.refresh_len, refresh);
        _ = setSlice(&entry.scope_buf, &entry.scope_len, scope);
    }

    fn listSandboxes(ctx: *anyopaque, allocator: Allocator) sandbox.backend.Outcome([]sandbox.backend.SandboxInfo) {
        return from(ctx).fake.asBackend().listSandboxes(allocator);
    }
    fn loadNetworkLog(ctx: *anyopaque, allocator: Allocator, sbx: []const u8) sandbox.backend.Outcome([]sandbox.backend.NetworkLogEntry) {
        return from(ctx).fake.asBackend().loadNetworkLog(allocator, sbx);
    }
    fn listPolicies(ctx: *anyopaque, allocator: Allocator, sbx: []const u8) sandbox.backend.Outcome([]sandbox.backend.PolicyRule) {
        return from(ctx).fake.asBackend().listPolicies(allocator, sbx);
    }
    fn listApprovals(ctx: *anyopaque, allocator: Allocator) sandbox.backend.Outcome([]sandbox.backend.ApprovalRequest) {
        return from(ctx).fake.asBackend().listApprovals(allocator);
    }
    fn respondApproval(ctx: *anyopaque, allocator: Allocator, id: []const u8, opt: []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).fake.asBackend().respondApproval(allocator, id, opt);
    }
    fn listSecrets(ctx: *anyopaque, allocator: Allocator, sbx: []const u8) sandbox.backend.Outcome([]sandbox.backend.SecretEntry) {
        const self = from(ctx);
        const base = switch (self.fake.asBackend().listSecrets(allocator, sbx)) {
            .ok => |v| v,
            .err => |e| return .{ .err = e },
        };
        var active_count: usize = 0;
        for (&self.dynamic) |*entry| {
            if (entry.active) active_count += 1;
        }
        if (active_count == 0) return .{ .ok = base };
        const out = allocator.alloc(sandbox.backend.SecretEntry, base.len + active_count) catch {
            if (base.len > 0) sandbox.backend.freeItems(sandbox.backend.SecretEntry, allocator, base);
            return .{ .err = .{ .kind = .io_failed } };
        };
        for (base, 0..) |entry, idx| out[idx] = entry;
        if (base.len > 0) allocator.free(base);
        var built = base.len;
        errdefer {
            for (out[0..built]) |*entry| entry.deinit(allocator);
            allocator.free(out);
        }
        for (&self.dynamic) |*entry| {
            if (!entry.active) continue;
            const scope = entry.scope_buf[0..entry.scope_len];
            const source = entry.source_buf[0..entry.source_len];
            const refresh = entry.refresh_buf[0..entry.refresh_len];
            out[built] = .{
                .name = allocator.dupe(u8, entry.name_buf[0..entry.name_len]) catch return .{ .err = .{ .kind = .io_failed } },
                .kind = allocator.dupe(u8, entry.kind_buf[0..entry.kind_len]) catch return .{ .err = .{ .kind = .io_failed } },
                .scope = allocator.dupe(u8, scope) catch return .{ .err = .{ .kind = .io_failed } },
                .type_name = allocator.dupe(u8, "service") catch return .{ .err = .{ .kind = .io_failed } },
                .source = if (source.len > 0) (allocator.dupe(u8, source) catch return .{ .err = .{ .kind = .io_failed } }) else null,
                .refresh = if (refresh.len > 0) (allocator.dupe(u8, refresh) catch return .{ .err = .{ .kind = .io_failed } }) else null,
            };
            built += 1;
        }
        return .{ .ok = out };
    }
    fn setSecret(ctx: *anyopaque, allocator: Allocator, service: []const u8, options: sandbox.backend.SetSecretOptions, secret: ?*security.secret_buf.DefaultSecretBuffer) sandbox.backend.Outcome(void) {
        const self = from(ctx);
        _ = setSlice(&self.last_service_buf, &self.last_service_len, service);
        _ = setSlice(&self.last_sandbox_buf, &self.last_sandbox_len, options.sandbox);
        self.last_force = options.force;
        self.last_command_len = 0;
        self.last_refresh_len = 0;
        self.last_secret_len = 0;
        self.had_secret = false;
        if (options.command) |cmd| _ = setSlice(&self.last_command_buf, &self.last_command_len, cmd);
        if (options.refresh) |refresh| _ = setSlice(&self.last_refresh_buf, &self.last_refresh_len, refresh);
        if (secret) |buf| {
            self.had_secret = true;
            _ = setSlice(&self.last_secret_buf, &self.last_secret_len, buf.slice());
        }
        const out = self.fake.asBackend().setSecret(allocator, service, options, secret);
        switch (out) {
            .ok => {
                if (options.command) |cmd| {
                    self.upsertDynamic(
                        service,
                        "command",
                        cmd,
                        options.refresh orelse "55m",
                        options.sandbox,
                    );
                } else {
                    self.upsertDynamic(service, "static", "", "", options.sandbox);
                }
            },
            .err => {},
        }
        return out;
    }
    fn removeSecret(ctx: *anyopaque, allocator: Allocator, service: []const u8, sbx: []const u8) sandbox.backend.Outcome(void) {
        const self = from(ctx);
        for (&self.dynamic) |*entry| {
            if (entry.active and std.mem.eql(u8, entry.name_buf[0..entry.name_len], service)) entry.active = false;
        }
        return self.fake.asBackend().removeSecret(allocator, service, sbx);
    }
    fn allowNetwork(ctx: *anyopaque, allocator: Allocator, sbx: []const u8, host: []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).fake.asBackend().allowNetwork(allocator, sbx, host);
    }
    fn denyNetwork(ctx: *anyopaque, allocator: Allocator, sbx: []const u8, host: []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).fake.asBackend().denyNetwork(allocator, sbx, host);
    }
    fn removeNetworkRule(ctx: *anyopaque, allocator: Allocator, sbx: []const u8, selector: sandbox.backend.RemoveRuleSelector) sandbox.backend.Outcome(void) {
        return from(ctx).fake.asBackend().removeNetworkRule(allocator, sbx, selector);
    }
    fn removeEnvironment(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).fake.asBackend().removeEnvironment(allocator, paths);
    }
    fn runEnvironment(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8, args: []const []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).fake.asBackend().runEnvironment(allocator, paths, args);
    }
    fn execEnvironment(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8, command: []const []const u8) sandbox.backend.Outcome(void) {
        return from(ctx).fake.asBackend().execEnvironment(allocator, paths, command);
    }
    fn streamEvents(ctx: *anyopaque, allocator: Allocator, callback: sandbox.backend.EventCallback) sandbox.backend.Outcome(void) {
        return from(ctx).fake.asBackend().streamEvents(allocator, callback);
    }
    fn removeEnvironmentNamed(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8, name: ?[]const u8) sandbox.backend.Outcome(void) {
        return from(ctx).fake.asBackend().removeEnvironmentNamed(allocator, paths, name);
    }
    fn runEnvironmentNamed(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8, args: []const []const u8, name: ?[]const u8) sandbox.backend.Outcome(void) {
        return from(ctx).fake.asBackend().runEnvironmentNamed(allocator, paths, args, name);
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
        .removeEnvironmentNamed = removeEnvironmentNamed,
        .runEnvironmentNamed = runEnvironmentNamed,
    };
};

const TestSpawner = struct {
    const Record = struct {
        kind: terminal.manager.PtyKind = .agent,
        argc: usize = 0,
        argv: [24][256]u8 = @splat(@splat(0)),
        argv_len: [24]usize = @splat(0),
    };
    records: [8]Record = @splat(Record{}),
    count: usize = 0,

    fn spawn(ctx: ?*anyopaque, allocator: Allocator, request: terminal.manager.SpawnRequest) terminal.manager.Error!*terminal.pty.PtyHandle {
        const self: *TestSpawner = @ptrCast(@alignCast(ctx.?));
        if (self.count >= self.records.len) return error.InvalidArgument;
        const rec = &self.records[self.count];
        rec.* = .{ .kind = request.kind };
        rec.argc = @min(request.argv.len, rec.argv.len);
        for (request.argv[0..rec.argc], 0..) |item, i| {
            const n = @min(item.len, rec.argv[i].len);
            @memcpy(rec.argv[i][0..n], item[0..n]);
            rec.argv_len[i] = n;
        }
        const handle = try terminal.pty.PtyHandle.initFakeWithSize(allocator, null, request.rows, request.cols);
        self.count += 1;
        return handle;
    }

    fn lastOf(self: *const TestSpawner, kind: terminal.manager.PtyKind) *const Record {
        var index = self.count;
        while (index > 0) {
            index -= 1;
            if (self.records[index].kind == kind) return &self.records[index];
        }
        unreachable;
    }

    fn countKind(self: *const TestSpawner, kind: terminal.manager.PtyKind) usize {
        var count: usize = 0;
        for (self.records[0..self.count]) |rec| {
            if (rec.kind == kind) count += 1;
        }
        return count;
    }

    fn arg(record: *const Record, index: usize) []const u8 {
        return record.argv[index][0..record.argv_len[index]];
    }
};

const SecretsFoldersProvider = struct {
    secrets: tui.session.DialogProvider,
    folders: tui.session.DialogProvider,

    fn select(self: *const SecretsFoldersProvider, kind: tui.focus.DialogKind) ?tui.session.DialogProvider {
        return switch (kind) {
            .secrets => self.secrets,
            .folders => self.folders,
            else => null,
        };
    }

    fn provider(self: *SecretsFoldersProvider) tui.session.DialogProvider {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn open(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        const self: *SecretsFoldersProvider = @ptrCast(@alignCast(ctx.?));
        const selected = self.select(kind) orelse return;
        if (selected.vtable.open) |func| func(selected.ctx, host, kind);
    }
    fn close(ctx: ?*anyopaque, kind: tui.focus.DialogKind) void {
        const self: *SecretsFoldersProvider = @ptrCast(@alignCast(ctx.?));
        const selected = self.select(kind) orelse return;
        if (selected.vtable.close) |func| func(selected.ctx, kind);
    }
    fn key(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, vkey: vaxis.Key) void {
        const self: *SecretsFoldersProvider = @ptrCast(@alignCast(ctx.?));
        const selected = self.select(kind) orelse return;
        if (selected.vtable.key) |func| func(selected.ctx, host, kind, vkey);
    }
    fn paste(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, text: []const u8) void {
        const self: *SecretsFoldersProvider = @ptrCast(@alignCast(ctx.?));
        const selected = self.select(kind) orelse return;
        if (selected.vtable.paste) |func| func(selected.ctx, host, kind, text);
    }
    fn event(_: ?*anyopaque, _: *tui.session.DialogHost, _: *const sandbox.backend.Event) void {}
    fn draw(ctx: ?*anyopaque, host: *tui.session.DialogHost, win: vaxis.Window, kind: tui.focus.DialogKind) bool {
        const self: *SecretsFoldersProvider = @ptrCast(@alignCast(ctx.?));
        const selected = self.select(kind) orelse return false;
        if (selected.vtable.draw) |func| return func(selected.ctx, host, win, kind);
        return false;
    }
    fn layer(ctx: ?*anyopaque, kind: tui.focus.DialogKind) tui.focus.DialogLayer {
        const self: *SecretsFoldersProvider = @ptrCast(@alignCast(ctx.?));
        const selected = self.select(kind) orelse return .root;
        if (selected.vtable.layer) |func| return func(selected.ctx, kind);
        return .root;
    }
    fn escapeSublayer(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        const self: *SecretsFoldersProvider = @ptrCast(@alignCast(ctx.?));
        const selected = self.select(kind) orelse return;
        if (selected.vtable.escapeSublayer) |func| func(selected.ctx, host, kind);
    }
    fn notice(ctx: ?*anyopaque, host: *tui.session.DialogHost, note: tui.router.Notice) void {
        const self: *SecretsFoldersProvider = @ptrCast(@alignCast(ctx.?));
        const kind = note.dialog_kind orelse return;
        const selected = self.select(kind) orelse return;
        if (selected.vtable.notice) |func| func(selected.ctx, host, note);
    }
    fn tick(ctx: ?*anyopaque, host: *tui.session.DialogHost) void {
        const self: *SecretsFoldersProvider = @ptrCast(@alignCast(ctx.?));
        const kind = if (host.router.focus.dialog) |dlg| dlg.kind else return;
        const selected = self.select(kind) orelse return;
        if (selected.vtable.tick) |func| func(selected.ctx, host);
    }

    const vtable = tui.session.DialogProvider.VTable{
        .open = open,
        .close = close,
        .key = key,
        .paste = paste,
        .event = event,
        .draw = draw,
        .layer = layer,
        .escapeSublayer = escapeSublayer,
        .notice = notice,
        .tick = tick,
    };
};

fn feedBytes(router: *tui.router.Router, bytes: []const u8) !void {
    _ = try router.feedHostBytes(bytes);
}

fn hasTempFile(dir: std.Io.Dir, sub_path: []const u8) !bool {
    var d = try dir.openDir(io, if (sub_path.len == 0) "." else sub_path, .{ .iterate = true });
    defer d.close(io);
    var it = d.iterate();
    while (try it.next(io)) |entry| {
        if (std.mem.indexOf(u8, entry.name, ".tmp.") != null) return true;
    }
    return false;
}

test "integration E2E CRT-IN-001 FLD-IN-001 secrets containment and hot recreation" {
    // @integration(CRT-IN-001#0b6b1b00)
    // @integration(FLD-IN-001#682a61d9)
    const allocator = std.testing.allocator;
    const sandbox_name = "claude-test-longproject";
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "workspace");
    try tmp.dir.createDirPath(io, "templates");
    try tmp.dir.createDirPath(io, "toolbin");
    try tmp.dir.createDirPath(io, "inherited");
    try tmp.dir.createDirPath(io, "shared_ro");

    const root = try testAbsPath(&tmp, allocator, "");
    defer allocator.free(root);
    const workspace_dir = try std.fmt.allocPrint(allocator, "{s}/workspace", .{root});
    defer allocator.free(workspace_dir);
    const templates_dir = try std.fmt.allocPrint(allocator, "{s}/templates", .{root});
    defer allocator.free(templates_dir);
    const toolbin_dir = try std.fmt.allocPrint(allocator, "{s}/toolbin", .{root});
    defer allocator.free(toolbin_dir);
    const inherited_dir = try std.fmt.allocPrint(allocator, "{s}/inherited", .{root});
    defer allocator.free(inherited_dir);
    const shared_ro_dir = try std.fmt.allocPrint(allocator, "{s}/shared_ro", .{root});
    defer allocator.free(shared_ro_dir);
    const local_path = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{workspace_dir});
    defer allocator.free(local_path);
    const template_path = try std.fmt.allocPrint(allocator, "{s}/team.yaml", .{templates_dir});
    defer allocator.free(template_path);
    const tool_path = try std.fmt.allocPrint(allocator, "{s}/secret-tool", .{toolbin_dir});
    defer allocator.free(tool_path);
    const local_tool_path = try std.fmt.allocPrint(allocator, "{s}/local-tool", .{workspace_dir});
    defer allocator.free(local_tool_path);

    try tmp.dir.writeFile(io, .{ .sub_path = "toolbin/secret-tool", .data = "#!/bin/sh\nexit 0\n" });
    try tmp.dir.setFilePermissions(io, "toolbin/secret-tool", std.Io.File.Permissions.fromMode(0o755), .{ .follow_symlinks = true });
    try tmp.dir.writeFile(io, .{ .sub_path = "workspace/local-tool", .data = "#!/bin/sh\nexit 0\n" });
    try tmp.dir.setFilePermissions(io, "workspace/local-tool", std.Io.File.Permissions.fromMode(0o755), .{ .follow_symlinks = true });

    const template_yaml = try std.fmt.allocPrint(
        allocator,
        "schemaVersion: 1\nagent: claude\nworkspace: .\nadditionalWorkspaces:\n  - path: {s}\n    readOnly: true\n",
        .{inherited_dir},
    );
    defer allocator.free(template_yaml);
    try tmp.dir.writeFile(io, .{ .sub_path = "templates/team.yaml", .data = template_yaml });

    const local_yaml = try std.fmt.allocPrint(
        allocator,
        "# perithek-template: team.yaml\nschemaVersion: 1\nname: {s}\nagent: claude\nworkspace: .\nsandboxOptions:\n  writableEnvFiles: false\nadditionalWorkspaces:\n  - path: {s}\n    readOnly: true\nsecrets:\n  toolfetch:\n    ref: vault://old\n",
        .{ sandbox_name, toolbin_dir },
    );
    defer allocator.free(local_yaml);
    try tmp.dir.writeFile(io, .{ .sub_path = "workspace/sbxenv.yaml", .data = local_yaml });

    const secret_ls_json = try readFixture(allocator, "testdata/sbx/json/real_v054_secret_ls.json");
    defer allocator.free(secret_ls_json);

    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"claude-test-longproject\",\"agent\":\"claude\",\"status\":\"running\"}]",
        .secrets_json = secret_ls_json,
        .approvals_json = "[]",
        .policy_ls_json = "{\"rules\":[]}",
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
        .events_json = "",
    });
    var secrets_backend = StatefulSecretsBackend{ .allocator = allocator, .fake = &fake };
    const sx = secrets_backend.asBackend();

    const worker = try sandbox.events.EventWorker.start(allocator, sx, .{
        .sandbox_name = sandbox_name,
        .io = io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 10,
        .max_backoff_ms = 20,
        .terminate_timeout_ms = 100,
    });
    defer worker.deinit();
    var waited: usize = 0;
    while (waited < 3000) : (waited += 5) {
        const s = worker.summary();
        if (s.initialized and s.resync_generation > 0) break;
        sleepMs(5);
    }
    try expect(worker.summary().initialized and worker.summary().resync_generation > 0);

    const env_paths = [_][]const u8{ template_path, local_path };
    var spawner = TestSpawner{};
    var manager = terminal.manager.Manager.init(allocator, .{
        .context = .{
            .env_paths = &env_paths,
            .cli_name = sandbox_name,
            .sbxenv_name = sandbox_name,
            .agent = "claude",
            .workdir_basename = "demo",
            .agent_args = &.{ "--resume", "--model", "x" },
        },
        .rows = 24,
        .cols = 80,
        .spawner = .{ .ctx = &spawner, .spawnFn = TestSpawner.spawn },
        .stderr_fd = null,
    });
    defer manager.deinit();
    try manager.startup();

    var osc_rec = RecordingOscWriter{};
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{
        .agent = "claude",
        .sandbox = sandbox_name,
        .writer = osc_rec.port(),
    });
    defer osc.deinit();

    var session_secrets = secrets.dialog.SessionSecretsDialog.init(.{
        .io = io,
        .local_path = local_path,
        .templates_dir = templates_dir,
    });
    defer session_secrets.deinit();
    var session_folders = folders.folders_dialog.SessionFoldersDialog.init(.{
        .io = io,
        .local_path = local_path,
        .templates_dir = templates_dir,
    });
    defer session_folders.deinit();

    var provider_impl = SecretsFoldersProvider{
        .secrets = session_secrets.provider(),
        .folders = session_folders.provider(),
    };
    var provider = provider_impl.provider();

    var port = TestTerminalPort{};
    const host_shortcut = try config.shortcut.Chord.parse("Ctrl+G");
    var router = try tui.router.Router.init(allocator, .{
        .host_shortcut = host_shortcut,
        .terminal = port.port(),
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();

    var bar = tui.status_bar.StatusBarState{
        .sandbox_name = sandbox_name,
        .agent_name = "claude",
        .host_shortcut = host_shortcut,
    };
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = sx,
        .worker = worker,
        .sandbox_name = sandbox_name,
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
        .manager = &manager,
        .env_paths = &env_paths,
        .cli_name = sandbox_name,
        .sbxenv_name = sandbox_name,
        .local_sbxenv_path = local_path,
        .templates_dir = templates_dir,
    };
    var overlay = tui.session.OverlayState{
        .worker = worker,
        .osc2_ctl = &osc,
        .provider = &provider,
        .dialog_host = &host,
    };
    router.overlay = overlay.sink();

    // [s]: load real v054 secret ls fixture (bare sandbox scope + omitted kind => 1 entry).
    try feedBytes(&router, "\x07");
    try expectEqual(tui.focus.Focus.menu, router.currentFocus());
    try feedBytes(&router, "s");
    try expectEqual(tui.focus.Focus.dialog, router.currentFocus());
    try expectEqual(tui.focus.DialogKind.secrets, router.focus.dialog.?.kind);
    try expect(session_secrets.dialog != null);
    const sec_dialog = &session_secrets.dialog.?;
    try expectEqual(@as(usize, 1), sec_dialog.count());
    try expectEqualStrings("anthropic", sec_dialog.entryAt(0).?.name);
    try expectEqual(secrets.manager.EntryClass.static_service, secrets.manager.Manager.classify(sec_dialog.entryAt(0).?));
    try expectEqual(@as(u32, 1), router.menu_model.counts.secret_count);

    // Add static secret over stdin: backend receives bytes, form wipes with secureZero, file unchanged.
    try feedBytes(&router, "a");
    try expectEqual(tui.focus.DialogLayer.sub_form, router.focus.dialog.?.layer);
    try feedBytes(&router, "github");
    try feedBytes(&router, "\t");
    try feedBytes(&router, "s3cr3t-token");
    try expectEqualStrings("s3cr3t-token", sec_dialog.form.secret.slice());
    try feedBytes(&router, "\r");
    try expectEqual(tui.focus.DialogLayer.root, router.focus.dialog.?.layer);
    try expectEqual(@as(usize, 1), fake.secret_sets);
    try expectEqualStrings("github", secrets_backend.lastService());
    try expect(secrets_backend.had_secret);
    try expectEqualStrings("s3cr3t-token", secrets_backend.lastSecret());
    try expect(!secrets_backend.last_force);
    try expect(sec_dialog.form.secret.isWiped());
    for (sec_dialog.form.secret.bytes) |b| try expectEqual(@as(u8, 0), b);
    const after_static = try readFile(allocator, local_path);
    defer allocator.free(after_static);
    try expectEqualStrings(local_yaml, after_static);
    try expect(std.mem.indexOf(u8, after_static, "s3cr3t-token") == null);
    try expectEqual(@as(usize, 2), sec_dialog.count());

    // Add command secret outside writable mounts: atomically persisted clearing ref:.
    const command_line = try std.fmt.allocPrint(allocator, "{s} fetch", .{tool_path});
    defer allocator.free(command_line);
    try feedBytes(&router, "a");
    try feedBytes(&router, "toolfetch");
    try feedBytes(&router, "\t\tc");
    try expectEqual(secrets.dialog.AddMode.command, sec_dialog.form.mode);
    try expectEqual(secrets.dialog.AddField.service, sec_dialog.form.field);
    try expectEqualStrings("toolfetch", sec_dialog.form.service());
    try feedBytes(&router, "\t");
    try expectEqual(secrets.dialog.AddField.command, sec_dialog.form.field);
    try feedBytes(&router, command_line);
    try feedBytes(&router, "\t");
    try feedBytes(&router, "30m");
    try feedBytes(&router, "\r");
    try expectEqual(tui.focus.DialogLayer.root, router.focus.dialog.?.layer);
    try expectEqual(@as(usize, 2), fake.secret_sets);
    try expectEqualStrings("toolfetch", secrets_backend.lastService());
    try expectEqualStrings(command_line, secrets_backend.lastCommand());
    try expectEqualStrings("30m", secrets_backend.lastRefresh());
    try expect(!secrets_backend.had_secret);
    const after_command = try readFile(allocator, local_path);
    defer allocator.free(after_command);
    try expect(std.mem.startsWith(u8, after_command, "# perithek-template: team.yaml\n"));
    try expect(std.mem.indexOf(u8, after_command, "writableEnvFiles: false") != null);
    try expect(std.mem.indexOf(u8, after_command, "toolfetch:") != null);
    try expect(std.mem.indexOf(u8, after_command, command_line) != null);
    try expect(std.mem.indexOf(u8, after_command, "refresh: 30m") != null);
    try expect(std.mem.indexOf(u8, after_command, "ref:") == null);
    try expect(!try hasTempFile(tmp.dir, "workspace"));

    // Command secret inside writable primary workspace is rejected (CRT-MGT-001.E2).
    const bad_command = try std.fmt.allocPrint(allocator, "{s} arg", .{local_tool_path});
    defer allocator.free(bad_command);
    try feedBytes(&router, "a");
    try feedBytes(&router, "badcmd");
    try feedBytes(&router, "\t\tc");
    try feedBytes(&router, "\t");
    try feedBytes(&router, bad_command);
    try expectEqual(secrets.dialog.AddField.command, sec_dialog.form.field);
    try feedBytes(&router, "\r");
    try expectEqual(tui.focus.DialogLayer.sub_form, router.focus.dialog.?.layer);
    try expectEqual(secrets.dialog.Layer.add_form, sec_dialog.layer);
    try expect(std.mem.indexOf(u8, sec_dialog.inlineError().?, "writable sandbox mount") != null);
    try expect(sec_dialog.form.secret.isWiped());
    try expectEqual(@as(usize, 2), fake.secret_sets);
    const after_reject = try readFile(allocator, local_path);
    defer allocator.free(after_reject);
    try expectEqualStrings(after_command, after_reject);
    try feedBytes(&router, "\x1b");
    try expectEqual(tui.focus.DialogLayer.root, router.focus.dialog.?.layer);

    // Close [s], open [f]. Shared sbxenv.yaml + inherited template.
    try feedBytes(&router, "\x1b");
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());
    try feedBytes(&router, "\x07");
    try feedBytes(&router, "f");
    try expectEqual(tui.focus.Focus.dialog, router.currentFocus());
    try expect(session_folders.dialog != null);
    const fld_dialog = &session_folders.dialog.?;
    try expectEqual(@as(usize, 1), fld_dialog.inherited_mounts.len);
    try expectEqualStrings(inherited_dir, fld_dialog.inherited_mounts[0].path);
    try expectEqual(@as(usize, 1), fld_dialog.local_mounts.len);
    try expectEqualStrings(toolbin_dir, fld_dialog.local_mounts[0].path);
    try expect(fld_dialog.local_mounts[0].read_only);

    // Reject adding RW mount enclosing persisted command secret (no modal, zero backend calls).
    const removals_before = fake.environment_removals;
    try feedBytes(&router, "a");
    try feedBytes(&router, root);
    try feedBytes(&router, " ");
    try expect(!fld_dialog.form.read_only);
    try feedBytes(&router, "\r");
    try expectEqual(tui.focus.DialogLayer.sub_form, router.focus.dialog.?.layer);
    try expectEqual(folders.folders_dialog.Layer.add_form, fld_dialog.layer);
    try expect(fld_dialog.inlineError() != null);
    try expect(std.mem.indexOf(u8, fld_dialog.inlineError().?, "command secret") != null);
    try expect(fld_dialog.pending_mounts == null);
    try expectEqual(removals_before, fake.environment_removals);
    try feedBytes(&router, "\x1b");
    try expectEqual(tui.focus.DialogLayer.root, router.focus.dialog.?.layer);

    // Reject RO->RW toggle of mount enclosing persisted command secret.
    try feedBytes(&router, "jj");
    try expectEqual(@as(usize, 2), fld_dialog.selected);
    try feedBytes(&router, "r");
    try expectEqual(tui.focus.DialogLayer.root, router.focus.dialog.?.layer);
    try expect(fld_dialog.local_mounts[0].read_only);
    try expect(fld_dialog.pending_mounts == null);
    try expect(std.mem.indexOf(u8, fld_dialog.inlineError().?, "command secret") != null);
    try expectEqual(removals_before, fake.environment_removals);

    // Add valid RO mount -> destructive #f87171 confirmation modal -> tick failure at step 3.
    try feedBytes(&router, "a");
    try feedBytes(&router, shared_ro_dir);
    try expect(fld_dialog.form.read_only);
    try feedBytes(&router, "\r");
    try expectEqual(folders.folders_dialog.Layer.confirm_recreate, fld_dialog.layer);
    try expectEqual(tui.focus.DialogLayer.confirm, router.focus.dialog.?.layer);
    {
        var screen = try vaxis.Screen.init(allocator, .{ .rows = 22, .cols = 110, .x_pixel = 0, .y_pixel = 0 });
        defer screen.deinit(allocator);
        try expect(provider.vtable.draw.?(provider.ctx, &host, rootWindow(&screen), .folders));
        try expectEqual(tui.tokens.danger_color.toVaxis(), screen.readCell(0, 0).?.style.fg);
        try expectScreenSafe(&screen);
        const text = try screenText(allocator, &screen);
        defer allocator.free(text);
        try expect(std.mem.indexOf(u8, text, "Confirm Sandbox Recreation") != null);
    }

    // Open VM to prove step 1 closes it, capture generation and event resync baseline.
    try manager.guestShortcut();
    try expect(manager.hasVm());
    const old_agent_gen = manager.agentGeneration();
    const resync_before = worker.summary().resync_generation;
    fake.remove_environment_failures_remaining = 1;
    fake.fixtures.ls_json = "[]";

    try feedBytes(&router, "\r");
    try expectEqual(folders.folders_dialog.Layer.recreating, fld_dialog.layer);
    try expectEqual(tui.focus.DialogLayer.recreating, router.focus.dialog.?.layer);
    try expectEqual(@as(usize, 0), fake.environment_removals);

    const tick_fn = provider.vtable.tick.?;
    tick_fn(provider.ctx, &host);
    try expectEqual(folders.recreate.Step.step_1_close_vm, fld_dialog.recreate_state.last_completed_step.?);
    try expect(!manager.hasVm());
    tick_fn(provider.ctx, &host);
    try expectEqual(folders.recreate.Step.step_2_detach_agent, fld_dialog.recreate_state.last_completed_step.?);
    try expect(!manager.hasAgent());
    tick_fn(provider.ctx, &host);
    try expectEqual(folders.folders_dialog.Layer.recovery_error, fld_dialog.layer);
    try expectEqual(tui.focus.DialogLayer.recovery_error, router.focus.dialog.?.layer);
    try expectEqual(folders.recreate.Step.step_3_remove_environment, fld_dialog.recreate_state.failed_step.?);
    try expectEqual(folders.recreate.Step.step_2_detach_agent, fld_dialog.recreate_state.last_completed_step.?);
    try expectEqual(@as(usize, 1), fake.environment_removals);

    // Retry via Router.handleKey('r') -> notice -> SessionFoldersDialog.beginRetry.
    try expectEqual(tui.router.Outcome.recreation_retrying, try router.handleKey(.{ .codepoint = 'r' }));
    try expectEqual(folders.folders_dialog.Layer.recreating, fld_dialog.layer);
    try expectEqual(tui.focus.DialogLayer.recreating, router.focus.dialog.?.layer);
    try expectEqual(folders.recreate.Step.step_3_remove_environment, fld_dialog.recreate_state.failed_step.?);
    try expectEqual(folders.recreate.Step.step_2_detach_agent, fld_dialog.recreate_state.last_completed_step.?);

    for (0..4) |_| tick_fn(provider.ctx, &host);
    try expectEqual(folders.folders_dialog.Layer.root, fld_dialog.layer);
    try expect(fld_dialog.recreate_state.isComplete());
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());
    try expectEqual(terminal.manager.Focus.agent, manager.currentFocus());
    try expect(manager.hasAgent());
    try expect(!manager.hasVm());
    try expectEqual(old_agent_gen + 1, manager.agentGeneration());
    try expectEqual(@as(usize, 2), spawner.countKind(.agent));

    // sbx env rm/run omit --force and initial agent_args; paths preserved without overlay.
    try expectEqualStrings(sandbox_name, fake.lastEnvironmentName());
    try expectEqualStrings(template_path, fake.lastEnvironmentPath(0).?);
    try expectEqualStrings(local_path, fake.lastEnvironmentPath(1).?);
    try expectEqual(@as(usize, 0), fake.environment_runs);
    const relaunch = spawner.lastOf(.agent);
    try expect(relaunch.argc >= 5);
    try expectEqualStrings("sbx", TestSpawner.arg(relaunch, 0));
    try expectEqualStrings("env", TestSpawner.arg(relaunch, 1));
    try expectEqualStrings("run", TestSpawner.arg(relaunch, 2));
    try expectEqualStrings("--name", TestSpawner.arg(relaunch, 3));
    try expectEqualStrings(sandbox_name, TestSpawner.arg(relaunch, 4));
    try expectEqualStrings(template_path, TestSpawner.arg(relaunch, 5));
    try expectEqualStrings(local_path, TestSpawner.arg(relaunch, 6));
    for (0..relaunch.argc) |i| {
        const arg = TestSpawner.arg(relaunch, i);
        try expect(!std.mem.eql(u8, arg, "--force"));
        try expect(!std.mem.eql(u8, arg, "--resume"));
        try expect(!std.mem.eql(u8, arg, "--model"));
        try expect(!std.mem.eql(u8, arg, "--"));
    }

    // Local file preserves template header, writableEnvFiles false, command secret, and mounts atomically.
    const final_local = try readFile(allocator, local_path);
    defer allocator.free(final_local);
    try expect(std.mem.startsWith(u8, final_local, "# perithek-template: team.yaml\n"));
    try expect(std.mem.indexOf(u8, final_local, "writableEnvFiles: false") != null);
    try expect(std.mem.indexOf(u8, final_local, command_line) != null);
    try expect(std.mem.indexOf(u8, final_local, toolbin_dir) != null);
    try expect(std.mem.indexOf(u8, final_local, shared_ro_dir) != null);
    try expect(std.mem.indexOf(u8, final_local, "s3cr3t-token") == null);
    const template_after = try readFile(allocator, template_path);
    defer allocator.free(template_after);
    try expectEqualStrings(template_yaml, template_after);
    try expect(!try hasTempFile(tmp.dir, "workspace"));

    var store = folders.store.Store{};
    var snapshot = try store.readMerged(io, allocator, local_path, templates_dir);
    defer snapshot.deinit(allocator);
    try expect(snapshot.local_exists);
    try expectEqual(@as(usize, 2), snapshot.env_paths.len);
    try expectEqualStrings(template_path, snapshot.env_paths[0]);
    try expectEqualStrings(local_path, snapshot.env_paths[1]);
    try expectEqual(@as(usize, 3), snapshot.additional_workspaces.len);

    // EventWorker resynced after recreation.
    waited = 0;
    var advanced = false;
    while (waited < 3000) : (waited += 5) {
        if (worker.summary().resync_generation > resync_before) {
            advanced = true;
            break;
        }
        sleepMs(5);
    }
    try expect(advanced);
}

// ============================================================================
// Journey 4: Security & isolation across all 7 ingresses
// ============================================================================

test "integration E2E all 7 ingresses non-host origin rejection, overlay exclusion, and safe mode" {
    // @integration(TRM-IN-001#f26bec6d)
    // @integration(TRM-IN-002#9157cd1b)
    // @integration(SBX-IN-001#96219b70)
    // @integration(TUI-IN-001#16c951b8)
    // @integration(NET-IN-001#94a69b9d)
    // @integration(CRT-IN-001#0b6b1b00)
    // @integration(FLD-IN-001#682a61d9)
    const allocator = std.testing.allocator;
    try expect(security.secret_buf.isSafeOptimizeMode(@import("builtin").mode));
    try expect(@import("builtin").mode == .debug or @import("builtin").mode == .safe);
    try expect(!security.secret_buf.isSafeOptimizeMode(.fast));
    try expect(!security.secret_buf.isSafeOptimizeMode(.small));

    const nonhost_origins = [_]security.authz.Origin{ .daemon_event, .agent_pty_output, .automatic_timer };

    // [a] Notifications & Approvals rejects non-host origins before any mutation.
    {
        const apr_raw = try readFixture(allocator, "testdata/sbx/json/real_v054_approval_ls.json");
        defer allocator.free(apr_raw);
        var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
            .approvals_json = apr_raw,
            .policy_ls_json = "{\"rules\":[]}",
            .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
            .events_json = "",
        });
        const sx = fake.asBackend();
        var dialog = try network.notifs_dialog.NotifsDialog.init(allocator, "claude-capsilo");
        defer dialog.deinit();
        try dialog.loadFromBackend(sx);
        try expectEqual(@as(usize, 2), dialog.approvals.count());
        for (nonhost_origins) |origin| {
            for ([_]network.notifs_dialog.Key{ .tab, .{ .char = 'y' }, .{ .char = 'x' }, .{ .char = 'a' } }) |key| {
                try expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(key, origin, sx, .{}));
            }
            try expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.{ .char = 'a' }, origin, sx, .{
                .ctx = null,
                .call = struct {
                    fn call(_: ?*anyopaque, _: []const u8) void {}
                }.call,
            }));
        }
        try expectEqual(@as(usize, 2), dialog.approvals.count());
        try expectEqual(@as(usize, 0), fake.approval_responses);
        try expectEqual(@as(usize, 0), fake.allow_calls);
    }

    // [n] NetworkDialog rejects non-host origins at handleKey top in every layer.
    {
        const policies_json = try readFixture(allocator, "testdata/sbx/json/real_v054_policy_ls.json");
        defer allocator.free(policies_json);
        var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
            .policy_ls_json = policies_json,
            .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
            .approvals_json = "[]",
            .events_json = "",
        });
        const sx = fake.asBackend();
        var dialog = try network.network_dialog.NetworkDialog.init(allocator, "opencode-perithek");
        defer dialog.deinit();
        try dialog.refreshFromBackend(sx);
        for (nonhost_origins) |origin| {
            for ([_]network.network_dialog.Layer{ .root, .sub_form, .confirm }) |layer| {
                dialog.layer = layer;
                for ([_]network.network_dialog.Key{ .tab, .{ .char = 'f' }, .{ .char = 'a' }, .{ .char = 'b' }, .{ .char = 'm' }, .{ .char = 'r' }, .enter, .escape }) |key| {
                    try expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(key, origin, sx));
                    try expectEqual(layer, dialog.layer);
                }
                try expectEqual(@as(usize, 0), fake.allow_calls + fake.deny_calls + fake.rule_removals);
            }
        }
    }

    // [s] SecretsDialog rejects non-host origins before state mutation.
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
        defer allocator.free(local_path);
        try tmp.dir.writeFile(io, .{
            .sub_path = "sbxenv.yaml",
            .data = "schemaVersion: 1\nname: claude-test-longproject\nagent: claude\nworkspace: .\n",
        });
        const secret_ls_json = try readFixture(allocator, "testdata/sbx/json/real_v054_secret_ls.json");
        defer allocator.free(secret_ls_json);
        var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
            .secrets_json = secret_ls_json,
            .approvals_json = "[]",
            .policy_ls_json = "{\"rules\":[]}",
            .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
            .events_json = "",
        });
        const sx = fake.asBackend();
        var dialog = try secrets.dialog.SecretsDialog.init(allocator, io, "claude-test-longproject", .{ .local_path = local_path });
        defer dialog.deinit();
        try dialog.loadFromBackend(sx);
        for (nonhost_origins) |origin| {
            for ([_]secrets.dialog.Key{ .{ .char = 'a' }, .{ .char = 'd' }, .down, .enter }) |key| {
                try expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(key, origin, sx));
                try expectEqual(secrets.dialog.Layer.root, dialog.layer);
            }
            try expectError(error.ExplicitHostUserActionRequired, dialog.handlePaste("injected", origin));
        }
        try expectEqual(@as(usize, 0), fake.secret_sets + fake.secret_removals);
        try expectEqual(@as(usize, 1), dialog.count());
    }

    // [f] FoldersDialog rejects non-host origins across root/add/confirm layers.
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
        defer allocator.free(local_path);
        try tmp.dir.writeFile(io, .{
            .sub_path = "sbxenv.yaml",
            .data = "schemaVersion: 1\nname: claude-test-longproject\nagent: claude\nworkspace: .\n",
        });
        var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
            .approvals_json = "[]",
            .policy_ls_json = "{\"rules\":[]}",
            .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
            .events_json = "",
        });
        var port = TestTerminalPort{};
        var router = try tui.router.Router.init(allocator, .{
            .terminal = port.port(),
            .overlay = tui.router.OverlaySink.noop(),
        });
        defer router.deinit();
        var osc = try tui.osc2.Osc2Controller.init(allocator, .{ .agent = "claude", .sandbox = "claude-test-longproject" });
        defer osc.deinit();
        var bar = tui.status_bar.StatusBarState{ .sandbox_name = "claude-test-longproject", .agent_name = "claude" };
        var dummy_worker: sandbox.events.EventWorker = undefined;
        var host = tui.session.DialogHost{
            .allocator = allocator,
            .backend = fake.asBackend(),
            .worker = &dummy_worker,
            .sandbox_name = "claude-test-longproject",
            .status_bar = &bar,
            .osc2 = &osc,
            .menu_model = &router.menu_model,
            .router = &router,
            .local_sbxenv_path = local_path,
        };
        var dialog = try folders.folders_dialog.FoldersDialog.init(allocator, io, "claude-test-longproject", .{ .local_path = local_path });
        defer dialog.deinit();
        try dialog.refresh();
        for (nonhost_origins) |origin| {
            try expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.{ .char = 'a' }, origin, &host));
            try expectEqual(folders.folders_dialog.Layer.root, dialog.layer);
            try expectError(error.ExplicitHostUserActionRequired, dialog.handlePaste("mount", origin));
        }
        try dialog.handleKey(.{ .char = 'a' }, .host_user_key, &host);
        try expectEqual(folders.folders_dialog.Layer.add_form, dialog.layer);
        for (nonhost_origins) |origin| {
            try expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.enter, origin, &host));
            try expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.{ .char = 'x' }, origin, &host));
            try expectEqual(folders.folders_dialog.Layer.add_form, dialog.layer);
            try expectEqual(@as(usize, 0), dialog.form.host().len);
            try expect(dialog.pending_mounts == null);
        }
        dialog.layer = .confirm_recreate;
        for (nonhost_origins) |origin| {
            try expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.enter, origin, &host));
            try expectEqual(folders.folders_dialog.Layer.confirm_recreate, dialog.layer);
        }
        try expectEqual(@as(usize, 0), fake.environment_removals);
    }

    // Router.beginRecreation rejects non-host origins and never mutates focus/layer.
    {
        var port = TestTerminalPort{};
        var router = try tui.router.Router.init(allocator, .{
            .terminal = port.port(),
            .overlay = tui.router.OverlaySink.noop(),
        });
        defer router.deinit();
        try router.openDialogForHost(.folders);
        try expectEqual(tui.focus.DialogLayer.root, router.focus.dialog.?.layer);
        const before = router.focus;
        for (nonhost_origins) |origin| {
            try expectError(error.ExplicitHostUserActionRequired, router.beginRecreation(origin));
            try expect(std.meta.eql(before, router.focus));
        }
        try expectError(error.ExplicitHostUserActionRequired, router.handleBackgroundEvent(.host_user_key, .notification_only));
    }

    // -a <agent> overlay path excluded by resolveLocalSbxenvPath and during [f] dialog open.
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
        defer allocator.free(local_path);
        const overlay_path = try testAbsPath(&tmp, allocator, "perithek-agent-123.yaml");
        defer allocator.free(overlay_path);
        const template_path = try testAbsPath(&tmp, allocator, "team.yaml");
        defer allocator.free(template_path);
        const local_yaml = "schemaVersion: 1\nname: claude-test-longproject\nagent: claude\nworkspace: .\n";
        const overlay_yaml = "schemaVersion: \"1\"\nagent: \"vibe\"\n";
        try tmp.dir.writeFile(io, .{ .sub_path = "sbxenv.yaml", .data = local_yaml });
        try tmp.dir.writeFile(io, .{ .sub_path = "perithek-agent-123.yaml", .data = overlay_yaml });
        const env_paths = [_][]const u8{ template_path, local_path, overlay_path };
        const resolved = tui.session.resolveLocalSbxenvPath(&env_paths, overlay_path);
        try expectEqualStrings(local_path, resolved);

        var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
            .approvals_json = "[]",
            .policy_ls_json = "{\"rules\":[]}",
            .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
            .events_json = "",
        });
        var port = TestTerminalPort{};
        var router = try tui.router.Router.init(allocator, .{
            .terminal = port.port(),
            .overlay = tui.router.OverlaySink.noop(),
        });
        defer router.deinit();
        var osc = try tui.osc2.Osc2Controller.init(allocator, .{ .agent = "claude", .sandbox = "claude-test-longproject" });
        defer osc.deinit();
        var bar = tui.status_bar.StatusBarState{ .sandbox_name = "claude-test-longproject", .agent_name = "claude" };
        var dummy_worker: sandbox.events.EventWorker = undefined;
        var host = tui.session.DialogHost{
            .allocator = allocator,
            .backend = fake.asBackend(),
            .worker = &dummy_worker,
            .sandbox_name = "claude-test-longproject",
            .status_bar = &bar,
            .osc2 = &osc,
            .menu_model = &router.menu_model,
            .router = &router,
            .env_paths = &env_paths,
            .local_sbxenv_path = resolved,
        };
        var session_folders = folders.folders_dialog.SessionFoldersDialog.init(.{
            .io = io,
            .local_path = "./sbxenv.yaml",
            .templates_dir = null,
        });
        defer session_folders.deinit();
        const provider = session_folders.provider();
        var overlay = tui.session.OverlayState{
            .worker = &dummy_worker,
            .osc2_ctl = &osc,
            .provider = &provider,
            .dialog_host = &host,
        };
        router.overlay = overlay.sink();
        try router.openDialogForHost(.folders);
        try expect(session_folders.dialog != null);
        try expectEqualStrings(local_path, session_folders.dialog.?.local_path);
        const overlay_after = try readFile(allocator, overlay_path);
        defer allocator.free(overlay_after);
        try expectEqualStrings(overlay_yaml, overlay_after);
    }
}

// ============================================================================
// Journey 5: TRM-IN-004, FLD-EDT-001, FLD-POL-001, SKL-IN-001, TUI-THM-001,
// TUI-NAV-001 menu actions and PageUp/PageDown cross-domain E2E
// ============================================================================

const PtyDriver = struct {
    master: c_int,
    keys: []const u8,
    delay_polls: usize = 20,
    stop: std.atomic.Value(bool) = .init(false),

    fn run(self: *PtyDriver) void {
        var polls: usize = 0;
        var sent = false;
        var out_buf: [4096]u8 = undefined;
        while (!self.stop.load(.acquire) and polls < 1500) : (polls += 1) {
            var fds = [_]std.posix.pollfd{.{ .fd = self.master, .events = std.posix.POLL.IN, .revents = 0 }};
            _ = std.posix.poll(&fds, 10) catch 0;
            if ((fds[0].revents & std.posix.POLL.IN) != 0) {
                const rc = std.c.read(self.master, &out_buf, out_buf.len);
                if (rc <= 0) {
                    if (rc < 0 and std.posix.errno(rc) != .AGAIN and std.posix.errno(rc) != .INTR) break;
                }
            }
            if (!sent and polls >= self.delay_polls) {
                var written: usize = 0;
                while (written < self.keys.len) {
                    const rc = std.c.write(self.master, self.keys[written..].ptr, self.keys.len - written);
                    if (rc > 0) {
                        written += @intCast(rc);
                        continue;
                    }
                    if (rc < 0 and (std.posix.errno(rc) == .INTR or std.posix.errno(rc) == .AGAIN)) continue;
                    break;
                }
                sent = true;
            }
        }
    }
};

const IntegrationPolicySyncer = struct {
    fn sync(_: ?*anyopaque, allocator: Allocator, request: terminal.cli.PolicySyncRequest) void {
        var effective = folders.sidecar.loadEffectivePolicies(
            allocator,
            request.io,
            request.local_path,
            request.templates_dir,
            null,
        ) catch |err| {
            security.log.warn("failed to load effective policies for sync", err);
            return;
        };
        defer effective.deinit(allocator);
        _ = folders.sidecar.syncDeclaredPolicies(
            allocator,
            request.backend,
            request.sandbox_name,
            &effective,
        ) catch |err| security.log.warn("failed to sync fresh sandbox policies", err);
    }
    fn syncer() terminal.cli.PolicySyncer {
        return .{ .ctx = null, .vtable = &vtable };
    }
    const vtable = terminal.cli.PolicySyncer.VTable{ .sync = sync };
};

const AllDialogsProvider = struct {
    network: tui.session.DialogProvider,
    secrets: tui.session.DialogProvider,
    folders: tui.session.DialogProvider,
    editor: tui.session.DialogProvider,
    skills: tui.session.DialogProvider,

    fn select(self: *const AllDialogsProvider, kind: tui.focus.DialogKind) ?tui.session.DialogProvider {
        return switch (kind) {
            .network, .approvals => self.network,
            .secrets => self.secrets,
            .folders => self.folders,
            .editor => self.editor,
            .skills => self.skills,
            .theme, .settings => null,
        };
    }
    fn provider(self: *AllDialogsProvider) tui.session.DialogProvider {
        return .{ .ctx = self, .vtable = &vtable };
    }
    fn open(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        const self: *AllDialogsProvider = @ptrCast(@alignCast(ctx.?));
        const selected = self.select(kind) orelse return;
        if (selected.vtable.open) |func| func(selected.ctx, host, kind);
    }
    fn close(ctx: ?*anyopaque, kind: tui.focus.DialogKind) void {
        const self: *AllDialogsProvider = @ptrCast(@alignCast(ctx.?));
        const selected = self.select(kind) orelse return;
        if (selected.vtable.close) |func| func(selected.ctx, kind);
    }
    fn key(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, vkey: vaxis.Key) void {
        const self: *AllDialogsProvider = @ptrCast(@alignCast(ctx.?));
        const selected = self.select(kind) orelse return;
        if (selected.vtable.key) |func| func(selected.ctx, host, kind, vkey);
    }
    fn paste(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, text: []const u8) void {
        const self: *AllDialogsProvider = @ptrCast(@alignCast(ctx.?));
        const selected = self.select(kind) orelse return;
        if (selected.vtable.paste) |func| func(selected.ctx, host, kind, text);
    }
    fn event(ctx: ?*anyopaque, host: *tui.session.DialogHost, ev: *const sandbox.backend.Event) void {
        const self: *AllDialogsProvider = @ptrCast(@alignCast(ctx.?));
        if (self.network.vtable.event) |func| func(self.network.ctx, host, ev);
    }
    fn draw(ctx: ?*anyopaque, host: *tui.session.DialogHost, win: vaxis.Window, kind: tui.focus.DialogKind) bool {
        const self: *AllDialogsProvider = @ptrCast(@alignCast(ctx.?));
        const selected = self.select(kind) orelse return false;
        if (selected.vtable.draw) |func| return func(selected.ctx, host, win, kind);
        return false;
    }
    fn layer(ctx: ?*anyopaque, kind: tui.focus.DialogKind) tui.focus.DialogLayer {
        const self: *AllDialogsProvider = @ptrCast(@alignCast(ctx.?));
        const selected = self.select(kind) orelse return .root;
        if (selected.vtable.layer) |func| return func(selected.ctx, kind);
        return .root;
    }
    fn escapeSublayer(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        const self: *AllDialogsProvider = @ptrCast(@alignCast(ctx.?));
        const selected = self.select(kind) orelse return;
        if (selected.vtable.escapeSublayer) |func| func(selected.ctx, host, kind);
    }
    fn notice(ctx: ?*anyopaque, host: *tui.session.DialogHost, note: tui.router.Notice) void {
        const self: *AllDialogsProvider = @ptrCast(@alignCast(ctx.?));
        const kind = note.dialog_kind orelse return;
        const selected = self.select(kind) orelse return;
        if (selected.vtable.notice) |func| func(selected.ctx, host, note);
    }
    fn tick(ctx: ?*anyopaque, host: *tui.session.DialogHost) void {
        const self: *AllDialogsProvider = @ptrCast(@alignCast(ctx.?));
        if (self.network.vtable.tick) |func| func(self.network.ctx, host);
        if (self.secrets.vtable.tick) |func| func(self.secrets.ctx, host);
        const kind = if (host.router.focus.dialog) |dlg| dlg.kind else return;
        const selected = self.select(kind) orelse return;
        if (selected.vtable.tick) |func| func(selected.ctx, host);
    }
    fn shutdown(ctx: ?*anyopaque) void {
        const self: *AllDialogsProvider = @ptrCast(@alignCast(ctx.?));
        inline for (.{ self.network, self.secrets, self.folders, self.editor, self.skills }) |p| {
            if (p.vtable.shutdown) |func| func(p.ctx);
        }
    }
    const vtable = tui.session.DialogProvider.VTable{
        .open = open,
        .close = close,
        .key = key,
        .paste = paste,
        .event = event,
        .draw = draw,
        .layer = layer,
        .escapeSublayer = escapeSublayer,
        .notice = notice,
        .tick = tick,
        .shutdown = shutdown,
    };
};

test "integration E2E TRM-IN-004 perithek edit standalone real editor saves atomically and malformed exits non-zero" {
    // @integration(TRM-IN-004#2341d897)
    // @integration(TRM-CLI-004.E3#cd892ce0)
    // @integration(FLD-EDT-001.S2#7d9fe26c)
    // @integration(TRM-CLI-004.S1#0fb934ab)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "xdg");
    try tmp.dir.createDirPath(io, "home");
    const root = try testAbsPath(&tmp, allocator, "");
    defer allocator.free(root);
    const xdg = try std.fmt.allocPrint(allocator, "{s}/xdg", .{root});
    defer allocator.free(xdg);
    const home = try std.fmt.allocPrint(allocator, "{s}/home", .{root});
    defer allocator.free(home);
    const local_path = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{root});
    defer allocator.free(local_path);
    const original =
        \\# perithek-template: team.yaml
        \\schemaVersion: 1
        \\name: api-dev
        \\agent: claude
        \\workspace: .
        \\lifecycle:
        \\  postStart:
        \\    - echo keep
        \\kits:
        \\  - go
        \\sandboxOptions:
        \\  cpus: 2
        \\  writableEnvFiles: false
        \\
    ;
    try tmp.dir.writeFile(io, .{ .sub_path = "sbxenv.yaml", .data = original });
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = "[]", .policy_ls_json = "{\"rules\":[]}", .events_json = "" });
    var pty = try HostPty.open();
    defer pty.deinit();
    var err_file = try tmp.dir.createFile(io, "edit.err", .{});
    var driver = PtyDriver{ .master = pty.master, .keys = "2\r\x7f4\r\x13\x1b" };
    const thread = try std.Thread.spawn(.{}, PtyDriver.run, .{&driver});
    const code = terminal.cli.runCli(allocator, .{
        .io = io,
        .streams = .{ .stdin_fd = pty.slave, .stdout_fd = pty.slave, .stderr_fd = err_file.handle },
        .env = .{ .xdg_config_home = xdg, .home = home },
        .version = "test",
        .base_dir = tmp.dir,
        .local_path = local_path,
        .env_editor = folders.editor_dialog.envEditor(),
        .backend = fake.asBackend(),
    }, &.{ "perithek", "edit", local_path });
    driver.stop.store(true, .release);
    thread.join();
    err_file.close(io);
    try expectEqual(@as(u8, 0), code);
    const err_text = try tmp.dir.readFileAlloc(io, "edit.err", allocator, .limited(65536));
    defer allocator.free(err_text);
    try expectEqual(@as(usize, 0), err_text.len);
    const saved = try readFile(allocator, local_path);
    defer allocator.free(saved);
    try expect(std.mem.indexOf(u8, saved, "cpus: 4") != null);
    try expect(std.mem.indexOf(u8, saved, "writableEnvFiles: false") != null);
    try expect(std.mem.indexOf(u8, saved, "lifecycle:") != null);
    try expect(std.mem.indexOf(u8, saved, "echo keep") != null);
    try expect(std.mem.indexOf(u8, saved, "kits:") != null);
    try expect(std.mem.indexOf(u8, saved, "# perithek-template") == null);
    try expectEqual(@as(usize, 0), fake.process_launches);
    try expectEqual(@as(usize, 0), fake.environment_removals);
    try expect(!try hasTempFile(tmp.dir, ""));

    // Malformed target exits non-zero before alternate screen, leaves file untouched (E3).
    const bad_path = try std.fmt.allocPrint(allocator, "{s}/bad.yaml", .{root});
    defer allocator.free(bad_path);
    const malformed = "schemaVersion: 1\nname: [unclosed\n";
    try tmp.dir.writeFile(io, .{ .sub_path = "bad.yaml", .data = malformed });
    var pty_bad = try HostPty.open();
    defer pty_bad.deinit();
    var bad_err = try tmp.dir.createFile(io, "bad.err", .{});
    const bad_code = terminal.cli.runCli(allocator, .{
        .io = io,
        .streams = .{ .stdin_fd = pty_bad.slave, .stdout_fd = pty_bad.slave, .stderr_fd = bad_err.handle },
        .env = .{ .xdg_config_home = xdg, .home = home },
        .version = "test",
        .base_dir = tmp.dir,
        .local_path = bad_path,
        .env_editor = folders.editor_dialog.envEditor(),
    }, &.{ "perithek", "edit", bad_path });
    bad_err.close(io);
    try expectEqual(@as(u8, 1), bad_code);
    const bad_err_text = try tmp.dir.readFileAlloc(io, "bad.err", allocator, .limited(65536));
    defer allocator.free(bad_err_text);
    try expect(std.mem.indexOf(u8, bad_err_text, "malformed YAML") != null);
    try expect(std.mem.indexOfScalar(u8, bad_err_text, 0x1b) == null);
    const bad_after = try readFile(allocator, bad_path);
    defer allocator.free(bad_after);
    try expectEqualStrings(malformed, bad_after);
}

test "integration E2E FLD-POL-001 fresh-sandbox sidecar policy sync through runCli" {
    // @integration(FLD-POL-001.S1#73a67795)
    // @integration(SKL-IN-001#c18b9e83)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "xdg");
    try tmp.dir.createDirPath(io, "home");
    const root = try testAbsPath(&tmp, allocator, "");
    defer allocator.free(root);
    const xdg = try std.fmt.allocPrint(allocator, "{s}/xdg", .{root});
    defer allocator.free(xdg);
    const home = try std.fmt.allocPrint(allocator, "{s}/home", .{root});
    defer allocator.free(home);
    const local_path = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{root});
    defer allocator.free(local_path);
    try tmp.dir.writeFile(io, .{
        .sub_path = "sbxenv.yaml",
        .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\nsandboxOptions:\n  writableEnvFiles: false\n",
    });
    try tmp.dir.writeFile(io, .{
        .sub_path = ".perithek.yaml",
        .data = "schemaVersion: \"1\"\npolicies:\n  allow:\n    - api.github.com\n  deny:\n    - telemetry.example.com\n",
    });
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[]",
        .policy_ls_json = "{\"rules\":[]}",
        .approvals_json = "[]",
        .events_json = "",
    });
    var pty = try HostPty.open();
    defer pty.deinit();
    var capture = LaunchCapture{};
    const code = terminal.cli.runCli(allocator, .{
        .io = io,
        .streams = .{ .stdin_fd = pty.slave, .stdout_fd = pty.slave, .stderr_fd = pty.slave },
        .env = .{ .xdg_config_home = xdg, .home = home },
        .version = "test",
        .base_dir = tmp.dir,
        .local_path = local_path,
        .env_store = folders.store.envStore(),
        .backend = fake.asBackend(),
        .policy_syncer = IntegrationPolicySyncer.syncer(),
        .session_runner = capture.runner(),
    }, &.{ "perithek", "run", "--agent", "claude" });
    try expectEqual(@as(u8, 0), code);
    try expect(capture.called);
    try expect(capture.fresh_sandbox_seen);
    try expect(capture.had_policy_syncer);
    try expectEqual(@as(usize, 1), fake.allow_calls);
    try expectEqual(@as(usize, 1), fake.deny_calls);
    try expectEqualStrings("telemetry.example.com", fake.lastHost());
    const side_file = try std.fmt.allocPrint(allocator, "{s}/.perithek.yaml", .{root});
    defer allocator.free(side_file);
    const side_after = try readFile(allocator, side_file);
    defer allocator.free(side_after);
    try expect(std.mem.indexOf(u8, side_after, "api.github.com") != null);
}

test "integration E2E FLD-EDT-001 S3 S4 SKL-IN-001 TUI-THM-001 TUI-NAV-001 Alt+M e k t and editor recreation/policy sync" {
    // @integration(FLD-EDT-001.S3#355a36c3)
    // @integration(FLD-EDT-001.S4#715b28c2)
    // @integration(SKL-IN-001#c18b9e83)
    // @integration(TUI-THM-001#d68d8ce6)
    // @integration(TUI-NAV-001#06ba5175)
    // @integration(TUI-NAV-001.I2#45fa698d)
    // @integration(TUI-NAV-001.I7#ac3ac8ac)
    const allocator = std.testing.allocator;
    const sandbox_name = "claude-editor-e2e";
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "xdg/perithek");
    try tmp.dir.createDirPath(io, "home");
    const root = try testAbsPath(&tmp, allocator, "");
    defer allocator.free(root);
    const xdg = try std.fmt.allocPrint(allocator, "{s}/xdg", .{root});
    defer allocator.free(xdg);
    const home = try std.fmt.allocPrint(allocator, "{s}/home", .{root});
    defer allocator.free(home);
    const config_path = try std.fmt.allocPrint(allocator, "{s}/xdg/perithek/config.json", .{root});
    defer allocator.free(config_path);
    const local_path = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{root});
    defer allocator.free(local_path);

    var local_yaml: std.ArrayList(u8) = .empty;
    defer local_yaml.deinit(allocator);
    try local_yaml.appendSlice(allocator, "schemaVersion: 1\nname: claude-editor-e2e\nagent: claude\nworkspace: .\nsandboxOptions:\n  writableEnvFiles: false\nenv:\n");
    for (0..40) |i| {
        const line = try std.fmt.allocPrint(allocator, "  KEY_{d}: value-{d}\n", .{ i, i });
        defer allocator.free(line);
        try local_yaml.appendSlice(allocator, line);
    }
    try tmp.dir.writeFile(io, .{ .sub_path = "sbxenv.yaml", .data = local_yaml.items });

    const skills_json = try readFixture(allocator, "testdata/sbx/json/skills_ls.json");
    defer allocator.free(skills_json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"claude-editor-e2e\",\"agent\":\"claude\",\"status\":\"running\",\"workspaces\":[]}]",
        .approvals_json = "[]",
        .policy_ls_json = "{\"rules\":[]}",
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
        .secrets_json = "{\"secrets\":[],\"custom_secrets\":[],\"shadowed_services\":[],\"env_only_count\":0}",
        .skills_ls_json = skills_json,
        .events_json = "",
    });
    const worker = try sandbox.events.EventWorker.start(allocator, fake.asBackend(), .{
        .sandbox_name = sandbox_name,
        .io = io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 10,
        .max_backoff_ms = 20,
        .terminate_timeout_ms = 100,
    });
    defer {
        worker.stopAndJoin();
        worker.deinit();
    }
    var waited: usize = 0;
    while (waited < 3000) : (waited += 5) {
        if (worker.summary().initialized and worker.summary().resync_generation > 0) break;
        sleepMs(5);
    }
    const env_paths = [_][]const u8{local_path};
    var spawner = TestSpawner{};
    var manager = terminal.manager.Manager.init(allocator, .{
        .context = .{
            .env_paths = &env_paths,
            .cli_name = sandbox_name,
            .sbxenv_name = sandbox_name,
            .agent = "claude",
            .workdir_basename = "demo",
        },
        .rows = 24,
        .cols = 100,
        .spawner = .{ .ctx = &spawner, .spawnFn = TestSpawner.spawn },
        .stderr_fd = null,
    });
    defer manager.deinit();
    try manager.startup();

    var osc_rec = RecordingOscWriter{};
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{ .agent = "claude", .sandbox = sandbox_name, .writer = osc_rec.port() });
    defer osc.deinit();
    var network_dialogs = network.network_dialog.SessionDialogs.init();
    defer network_dialogs.deinit();
    var session_secrets = secrets.dialog.SessionSecretsDialog.init(.{ .io = io, .local_path = local_path });
    defer session_secrets.deinit();
    var session_folders = folders.folders_dialog.SessionFoldersDialog.init(.{ .io = io, .local_path = local_path });
    defer session_folders.deinit();
    var session_editor = folders.editor_dialog.SessionEditorDialog.init(.{ .io = io, .local_path = local_path });
    defer session_editor.deinit();
    var session_skills = skills.dialog.SessionSkillsDialog.init(.{ .io = io, .local_path = local_path, .sandbox_active = true });
    defer session_skills.deinit();
    var provider_impl = AllDialogsProvider{
        .network = network_dialogs.provider(),
        .secrets = session_secrets.provider(),
        .folders = session_folders.provider(),
        .editor = session_editor.provider(),
        .skills = session_skills.provider(),
    };
    const provider = provider_impl.provider();

    var port = TestTerminalPort{};
    var router = try tui.router.Router.init(allocator, .{
        .terminal = port.port(),
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();
    var bar = tui.status_bar.StatusBarState{ .sandbox_name = sandbox_name, .agent_name = "claude" };
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = fake.asBackend(),
        .worker = worker,
        .sandbox_name = sandbox_name,
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
        .manager = &manager,
        .env_paths = &env_paths,
        .cli_name = sandbox_name,
        .sbxenv_name = sandbox_name,
        .local_sbxenv_path = local_path,
        .templates_dir = null,
        .io = io,
        .config_path = config_path,
    };
    var overlay = tui.session.OverlayState{
        .worker = worker,
        .osc2_ctl = &osc,
        .provider = &provider,
        .dialog_host = &host,
    };
    router.overlay = overlay.sink();

    // [Alt+M] menu supports 8 actions and dispatches [k] Skills Store with PageUp/PageDown.
    try feedBytes(&router, "\x1bm");
    try expectEqual(tui.focus.Focus.menu, router.currentFocus());
    try feedBytes(&router, "k");
    try expectEqual(tui.focus.Focus.dialog, router.currentFocus());
    try expectEqual(tui.focus.DialogKind.skills, router.focus.dialog.?.kind);
    try expect(session_skills.dialog != null);
    try expectEqual(@as(usize, 2), session_skills.dialog.?.count());
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try expect(provider.vtable.draw.?(provider.ctx, &host, rootWindow(&screen), .skills));
    {
        const text = try screenText(allocator, &screen);
        defer allocator.free(text);
        try expect(std.mem.indexOf(u8, text, "Skills Store") != null);
        try expect(std.mem.indexOf(u8, text, "frontend-design") != null);
    }
    try feedBytes(&router, "\x1b");
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());

    // [Alt+M] [t] opens Theme modal; PageDown moves selection, Esc restores focus.
    try feedBytes(&router, "\x1bm");
    try feedBytes(&router, "t");
    try expectEqual(tui.focus.Focus.dialog, router.currentFocus());
    try expectEqual(tui.focus.DialogKind.theme, router.focus.dialog.?.kind);
    const theme_before = overlay.theme_dialog.?.selectedIndex();
    try feedBytes(&router, "\x1b[6~");
    try expect(overlay.theme_dialog.?.selectedIndex() != theme_before);
    try feedBytes(&router, "\x1b[5~");
    try expectEqual(theme_before, overlay.theme_dialog.?.selectedIndex());
    try feedBytes(&router, "\x1b");
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());

    // [Alt+M] [e] opens editor huge local preview; PageDown scrolls YAML preview.
    // Draw through `router.chromeLayout` (matching `tui.session.runSessionLoop`)
    // to prove in-session editing renders the exact same full-viewport split view
    // as standalone `perithek edit` on both 120x36 and minimum-wide 80x24 screens.
    try feedBytes(&router, "\x1bm");
    try feedBytes(&router, "e");
    try expectEqual(tui.focus.Focus.dialog, router.currentFocus());
    try expectEqual(tui.focus.DialogKind.editor, router.focus.dialog.?.kind);
    try expect(session_editor.dialog != null);
    try feedBytes(&router, "\x1b[6~");
    try expect(session_editor.dialog.?.model.preview_scroll > 0);
    {
        const layout = router.chromeLayout(screen.width, screen.height);
        const box = layout.dialog_box.?;
        try expectEqual(@as(u16, 0), box.x);
        try expectEqual(@as(u16, 0), box.y);
        try expectEqual(screen.width, box.width);
        try expectEqual(screen.height - 1, box.height);
        const child = rootWindow(&screen).child(.{
            .x_off = @intCast(box.x),
            .y_off = @intCast(box.y),
            .width = box.width,
            .height = box.height,
        });
        try expect(provider.vtable.draw.?(provider.ctx, &host, child, .editor));
        const text = try screenText(allocator, &screen);
        defer allocator.free(text);
        try expect(std.mem.indexOf(u8, text, "[1] Identity") != null);
        try expect(std.mem.indexOf(u8, text, "[Ctrl+P: YAML Preview]") == null);
        try expect(std.mem.indexOf(u8, text, ".perithek.yaml") == null);
        try expect(std.mem.indexOf(u8, text, "writableEnvFiles: false") != null);
        try expect(std.mem.indexOf(u8, text, "YAML Preview (live") != null);
        // Form is on the left pane and generated YAML preview is on the right pane.
        const tabs_idx = std.mem.indexOf(u8, text, "[1] Identity").?;
        const yaml_idx = std.mem.indexOf(u8, text, "sbxenv.yaml").?;
        try expect(tabs_idx < yaml_idx);
    }
    {
        var screen_80 = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
        defer screen_80.deinit(allocator);
        const layout_80 = router.chromeLayout(screen_80.width, screen_80.height);
        const box_80 = layout_80.dialog_box.?;
        try expectEqual(@as(u16, 80), box_80.width);
        try expectEqual(@as(u16, 23), box_80.height);
        const child_80 = rootWindow(&screen_80).child(.{
            .x_off = @intCast(box_80.x),
            .y_off = @intCast(box_80.y),
            .width = box_80.width,
            .height = box_80.height,
        });
        try expect(provider.vtable.draw.?(provider.ctx, &host, child_80, .editor));
        const text_80 = try screenText(allocator, &screen_80);
        defer allocator.free(text_80);
        try expect(std.mem.indexOf(u8, text_80, "[1] Identity") != null);
        try expect(std.mem.indexOf(u8, text_80, "[Ctrl+P: YAML Preview]") == null);
        try expect(std.mem.indexOf(u8, text_80, "YAML Preview (live") != null);
        const tabs_idx_80 = std.mem.indexOf(u8, text_80, "[1] Identity").?;
        const yaml_idx_80 = std.mem.indexOf(u8, text_80, "sbxenv.yaml").?;
        try expect(tabs_idx_80 < yaml_idx_80);
    }

    // 'k' in Options opens the Skills overlay instead of moving cursor up.
    try feedBytes(&router, "2");
    try expectEqual(folders.editor_model.Section.options, session_editor.dialog.?.model.section);
    session_editor.dialog.?.model.selected_row = 3;
    try feedBytes(&router, "k");
    try expectEqual(folders.editor_dialog.Layer.skills_overlay, session_editor.dialog.?.layer);
    try feedBytes(&router, "\x1b");
    try expectEqual(folders.editor_dialog.Layer.editor, session_editor.dialog.?.layer);

    // Router-level dirty Esc opens unsaved_guard; discard and reopen reloads disk.
    try session_editor.dialog.?.model.setOptionValue("cpus", "3");
    try feedBytes(&router, "\x1b");
    try expectEqual(folders.editor_dialog.Layer.unsaved_guard, session_editor.dialog.?.layer);
    try expectEqual(tui.focus.Focus.dialog, router.currentFocus());
    try feedBytes(&router, "\x1b");
    try expectEqual(folders.editor_dialog.Layer.editor, session_editor.dialog.?.layer);
    try feedBytes(&router, "\x1b");
    try expectEqual(folders.editor_dialog.Layer.unsaved_guard, session_editor.dialog.?.layer);
    try feedBytes(&router, "d");
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());
    try feedBytes(&router, "\x1bm");
    try feedBytes(&router, "e");
    try expectEqual(tui.focus.Focus.dialog, router.currentFocus());
    try expect(session_editor.dialog.?.model.optionValue("cpus") == null);
    try expect(!session_editor.dialog.?.model.isDirty());

    // Policy-only change in session saves .perithek.yaml and applies live without recreation.
    try session_editor.dialog.?.model.addPolicy(.allow, "api.openai.com");
    _ = try router.handleKey(.{ .codepoint = 's', .mods = .{ .ctrl = true } });
    try expectEqual(folders.editor_dialog.Layer.policy_confirm, session_editor.dialog.?.layer);
    try feedBytes(&router, "y");
    try expectEqual(folders.editor_dialog.Layer.editor, session_editor.dialog.?.layer);
    try expectEqual(@as(usize, 1), fake.allow_calls);
    try expectEqual(@as(usize, 0), fake.environment_removals);
    const side_path = try std.fmt.allocPrint(allocator, "{s}/.perithek.yaml", .{root});
    defer allocator.free(side_path);
    const side_text = try readFile(allocator, side_path);
    defer allocator.free(side_text);
    try expect(std.mem.indexOf(u8, side_text, "api.openai.com") != null);

    // Creation change opens destructive confirmation, then hot recreation returns focus to AGENT.
    try session_editor.dialog.?.model.addEnvVar("FOO", "bar");
    _ = try router.handleKey(.{ .codepoint = 's', .mods = .{ .ctrl = true } });
    try expectEqual(folders.editor_dialog.Layer.recreation_confirm, session_editor.dialog.?.layer);
    try expect(provider.vtable.draw.?(provider.ctx, &host, rootWindow(&screen), .editor));
    {
        const text = try screenText(allocator, &screen);
        defer allocator.free(text);
        try expect(std.mem.indexOf(u8, text, "Confirm Sandbox Recreation") != null);
    }
    try feedBytes(&router, "y");
    try expectEqual(folders.editor_dialog.Layer.recreating, session_editor.dialog.?.layer);
    const tick_fn = provider.vtable.tick.?;
    for (0..8) |_| {
        tick_fn(provider.ctx, &host);
    }
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());
    try expectEqual(@as(usize, 1), fake.environment_removals);
    try expect(manager.hasAgent());
    const local_after = try readFile(allocator, local_path);
    defer allocator.free(local_after);
    try expect(std.mem.indexOf(u8, local_after, "FOO: bar") != null);
    try expect(std.mem.indexOf(u8, local_after, "writableEnvFiles: false") != null);
    try expect(!try hasTempFile(tmp.dir, ""));
}

test "integration E2E TUI-NAV-001 TUI-NAV-002 TUI-BAR-001 Alt+M Alt+I Alt+H directional focus and [c] Settings live save/revert" {
    // @integration(TUI-NAV-001.I2#45fa698d)
    // @integration(TUI-NAV-001.I7#ac3ac8ac)
    // @integration(TUI-NAV-002.I2#cd081616)
    // @integration(TUI-NAV-002.I3#e3286364)
    // @integration(TUI-NAV-002.S4#7413b8ac)
    // @integration(TUI-BAR-001.I2#7d6534ea)
    // @integration(TUI-BAR-001.I3#e7d8a4f3)
    // @integration(CFG-HST-001.I8#a773fd09)
    const allocator = std.testing.allocator;
    const sandbox_name = "claude-split-e2e";
    const previous_theme = tui.tokens.activeTheme();
    defer tui.tokens.setActiveTheme(previous_theme);
    tui.tokens.setActiveThemeId(.dark, .dark);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "xdg/perithek");
    try tmp.dir.createDirPath(io, "home");
    const root = try testAbsPath(&tmp, allocator, "");
    defer allocator.free(root);
    const xdg = try std.fmt.allocPrint(allocator, "{s}/xdg", .{root});
    defer allocator.free(xdg);
    const home = try std.fmt.allocPrint(allocator, "{s}/home", .{root});
    defer allocator.free(home);
    const config_path = try std.fmt.allocPrint(allocator, "{s}/xdg/perithek/config.json", .{root});
    defer allocator.free(config_path);
    const local_path = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{root});
    defer allocator.free(local_path);
    const initial_json = "{\"bell_alert\":true,\"theme\":\"dark\"}";
    try tmp.dir.writeFile(io, .{ .sub_path = "xdg/perithek/config.json", .data = initial_json });
    try tmp.dir.writeFile(io, .{
        .sub_path = "sbxenv.yaml",
        .data = "schemaVersion: 1\nname: claude-split-e2e\nagent: claude\nworkspace: .\nsandboxOptions:\n  writableEnvFiles: false\n",
    });

    const env = config.config.Env{ .xdg_config_home = xdg, .home = home };
    var cfg = try config.config.loadFromPath(io, allocator, config_path, env);
    defer cfg.deinit(allocator);
    try expectEqualStrings(config_path, cfg.config_path.?);

    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[]",
        .approvals_json = "[]",
        .policy_ls_json = "{\"rules\":[]}",
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
        .events_json = "",
    });
    const env_paths = [_][]const u8{local_path};
    var spawner = TestSpawner{};
    var manager = terminal.manager.Manager.init(allocator, .{
        .context = .{
            .env_paths = &env_paths,
            .cli_name = sandbox_name,
            .sbxenv_name = sandbox_name,
            .agent = "claude",
            .workdir_basename = "demo",
        },
        .rows = 30,
        .cols = 120,
        .spawner = .{ .ctx = &spawner, .spawnFn = TestSpawner.spawn },
        .stderr_fd = null,
        .split_position = cfg.split_position,
        .split_size_percent = cfg.split_size_percent,
    });
    defer manager.deinit();
    try manager.startAgent();

    var dummy_worker: sandbox.events.EventWorker = undefined;
    var osc_rec = RecordingOscWriter{};
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{
        .agent = "claude",
        .sandbox = sandbox_name,
        .writer = osc_rec.port(),
    });
    defer osc.deinit();
    var overlay = tui.session.OverlayState{
        .worker = &dummy_worker,
        .osc2_ctl = &osc,
    };
    defer overlay.deinit();
    var router = try tui.router.Router.initForManager(allocator, &manager, cfg, overlay.sink());
    defer router.deinit();
    var bar = tui.status_bar.StatusBarState{
        .focus = .agent,
        .sandbox_name = sandbox_name,
        .agent_name = "claude",
        .host_shortcut = cfg.host_shortcut,
        .guest_shortcut = cfg.guest_shortcut,
        .split_shortcut = cfg.split_shortcut,
    };
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = fake.asBackend(),
        .worker = &dummy_worker,
        .sandbox_name = sandbox_name,
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
        .manager = &manager,
        .env_paths = &env_paths,
        .cli_name = sandbox_name,
        .sbxenv_name = sandbox_name,
        .local_sbxenv_path = local_path,
        .templates_dir = null,
        .io = io,
        .config_path = config_path,
    };
    overlay.dialog_host = &host;
    router.overlay = overlay.sink();

    const alt_up = vaxis.Key{ .codepoint = vaxis.Key.up, .mods = .{ .alt = true } };
    const alt_down = vaxis.Key{ .codepoint = vaxis.Key.down, .mods = .{ .alt = true } };
    const alt_left = vaxis.Key{ .codepoint = vaxis.Key.left, .mods = .{ .alt = true } };
    const alt_right = vaxis.Key{ .codepoint = vaxis.Key.right, .mods = .{ .alt = true } };

    // Alt+M opens the 8-item menu; Alt+I/Alt+H are consumed inside MENU; Esc returns to AGENT.
    try feedBytes(&router, "\x1bm");
    try expectEqual(tui.focus.Focus.menu, router.currentFocus());
    try expectEqual(tui.router.Outcome.overlay_key_ignored, try router.handleKey(.{ .codepoint = 'i', .mods = .{ .alt = true } }));
    try expectEqual(tui.focus.Focus.menu, router.currentFocus());
    try expect(!manager.hasVm());
    try feedBytes(&router, "\x1b");
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());

    // Alt+I toggles the floating VM console lazily and back to AGENT without closing it.
    try feedBytes(&router, "\x1bi");
    try expectEqual(tui.focus.Focus.vm, router.currentFocus());
    try expectEqual(terminal.manager.Focus.vm, manager.currentFocus());
    try expect(manager.hasVm());
    try expect(manager.vmHandle() != null);
    try feedBytes(&router, "\x1bi");
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());
    try expectEqual(terminal.manager.Focus.agent, manager.currentFocus());
    try expect(manager.hasVm());

    // Alt+H opens an independent docked split console; SPLIT badge/hints render in status bar.
    try feedBytes(&router, "\x1bh");
    try expectEqual(tui.focus.Focus.split, router.currentFocus());
    try expectEqual(terminal.manager.Focus.split, manager.currentFocus());
    try expect(manager.isSplitVisible());
    try expect(manager.hasSplitVm());
    try expect(manager.splitHandle().? != manager.vmHandle().?);
    try expectEqual(@as(usize, 1), spawner.countKind(.vm));
    try expectEqual(@as(usize, 1), spawner.countKind(.split_vm));
    bar.focus = .split;
    {
        var row = try tui.status_bar.renderRow(allocator, &bar, 120);
        defer row.deinit(allocator);
        var buf: [1024]u8 = undefined;
        const text = row.rowText(&buf);
        try expect(std.mem.indexOf(u8, text, "[ SPLIT ]") != null);
        try expect(std.mem.indexOf(u8, text, "Alt+M menu · Alt+I vm · Alt+H split") != null);
        try expect(row.at(2).?.bg.eql(tui.tokens.split_badge_bg));
    }

    // Bottom split directional routing forwards zero bytes to both PTYs.
    const agent_handle = manager.agentHandle().?;
    const split_handle = manager.splitHandle().?;
    try expectEqual(tui.router.Outcome.focus_switched_agent, try router.handleKey(alt_up));
    try expectEqual(terminal.manager.Focus.agent, manager.currentFocus());
    try expectEqual(tui.router.Outcome.focus_switched_split, try router.handleKey(alt_down));
    try expectEqual(terminal.manager.Focus.split, manager.currentFocus());
    try expectEqual(tui.router.Outcome.focus_switched_agent, try router.handleKey(alt_up));
    try expectEqual(@as(usize, 0), agent_handle.writeCount());
    try expectEqual(@as(usize, 0), split_handle.writeCount());

    // [c] Settings opens from Alt+M, live-applies position/size/shortcut, Esc reverts with zero writes.
    bar.focus = .agent;
    try feedBytes(&router, "\x1bm");
    try feedBytes(&router, "c");
    try expectEqual(tui.focus.Focus.dialog, router.currentFocus());
    try expectEqual(tui.focus.DialogKind.settings, router.focus.dialog.?.kind);
    try expect(overlay.settings_dialog != null);
    try expect(overlay.settings_dialog.?.selectedIndex() == 0);
    {
        var screen = try vaxis.Screen.init(allocator, .{ .rows = 22, .cols = 76, .x_pixel = 0, .y_pixel = 0 });
        defer screen.deinit(allocator);
        try expect(overlay.drawSettingsDialog(&host, rootWindow(&screen), .settings));
        const screen_text = try screenText(allocator, &screen);
        defer allocator.free(screen_text);
        try expect(std.mem.indexOf(u8, screen_text, "Settings") != null);
        try expect(std.mem.indexOf(u8, screen_text, "Split position") != null);
        try expect(screen.readCell(0, 0).?.style.fg.eql(tui.tokens.dark_theme.border_dialog.toVaxis()));
    }
    // Right cycles split_position bottom -> top live.
    try feedBytes(&router, "\x1b[C");
    try expectEqual(config.SplitPosition.top, manager.options.split_position);
    try expectEqual(config.SplitPosition.top, router.splitPosition());
    // Down to Split size; Right adjusts 35 -> 40 live.
    try feedBytes(&router, "j");
    try feedBytes(&router, "\x1b[C");
    try expectEqual(@as(u8, 40), manager.options.split_size_percent);
    try expectEqual(@as(u8, 40), overlay.settings_dialog.?.currentDraft().split_size_percent);
    // Down to Host menu; Enter starts recording; Alt+Z is passed to Settings (not menu/split) live.
    try feedBytes(&router, "j");
    try feedBytes(&router, "\r");
    try expect(overlay.settings_dialog.?.isRecording());
    try feedBytes(&router, "\x1bz");
    try expect(!overlay.settings_dialog.?.isRecording());
    try expect(router.shortcuts().host_shortcut.eql(try config.shortcut.Chord.parse("Alt+Z")));
    try expect(bar.host_shortcut.eql(try config.shortcut.Chord.parse("Alt+Z")));
    try expectEqual(tui.focus.Focus.dialog, router.currentFocus());
    const before_esc = try readFile(allocator, config_path);
    defer allocator.free(before_esc);
    try expectEqualStrings(initial_json, before_esc);

    // Esc reverts all live changes and writes zero bytes to disk.
    try feedBytes(&router, "\x1b");
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());
    try expect(overlay.settings_dialog == null);
    try expectEqual(config.SplitPosition.bottom, manager.options.split_position);
    try expectEqual(@as(u8, 35), manager.options.split_size_percent);
    try expectEqual(config.SplitPosition.bottom, router.splitPosition());
    try expect(router.shortcuts().host_shortcut.eql(try config.shortcut.Chord.parse("Alt+M")));
    try expect(bar.host_shortcut.eql(try config.shortcut.Chord.parse("Alt+M")));
    const after_esc = try readFile(allocator, config_path);
    defer allocator.free(after_esc);
    try expectEqualStrings(initial_json, after_esc);
    try expect(!try hasTempFile(tmp.dir, "xdg/perithek"));

    // Reopen [c], set top/40/Alt+Z, save atomically with s preserving unrelated keys.
    try feedBytes(&router, "\x1bm");
    try feedBytes(&router, "c");
    try feedBytes(&router, "\x1b[C"); // bottom -> top
    try feedBytes(&router, "j");
    try feedBytes(&router, "\x1b[C"); // 35 -> 40
    try feedBytes(&router, "j");
    try feedBytes(&router, "\r");
    try feedBytes(&router, "\x1bz");
    try feedBytes(&router, "s");
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());
    try expect(overlay.settings_dialog == null);
    const saved_text = try readFile(allocator, config_path);
    defer allocator.free(saved_text);
    var saved_json = try std.json.parseFromSlice(std.json.Value, allocator, saved_text, .{});
    defer saved_json.deinit();
    try expectEqualStrings("top", saved_json.value.object.get("split_position").?.string);
    try expectEqual(@as(i64, 40), saved_json.value.object.get("split_size_percent").?.integer);
    try expectEqualStrings("Alt+Z", saved_json.value.object.get("host_shortcut").?.string);
    try expectEqualStrings("Alt+I", saved_json.value.object.get("guest_shortcut").?.string);
    try expectEqualStrings("Alt+H", saved_json.value.object.get("split_shortcut").?.string);
    try expect(saved_json.value.object.get("bell_alert").?.bool);
    try expectEqualStrings("dark", saved_json.value.object.get("theme").?.string);
    try expect(!try hasTempFile(tmp.dir, "xdg/perithek"));
    try expect(bar.host_shortcut.eql(try config.shortcut.Chord.parse("Alt+Z")));
    try expectEqual(config.SplitPosition.top, router.splitPosition());
    try expectEqual(@as(u8, 40), manager.options.split_size_percent);
    {
        var row = try tui.status_bar.renderRow(allocator, &bar, 140);
        defer row.deinit(allocator);
        var buf: [1024]u8 = undefined;
        const text = row.rowText(&buf);
        try expect(std.mem.indexOf(u8, text, "Alt+Z menu · Alt+I vm · Alt+H split") != null);
    }

    // Old Alt+M is now ordinary PTY input; new Alt+Z opens the menu.
    const writes_before = agent_handle.writeCount();
    try feedBytes(&router, "\x1bm");
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());
    try expectEqual(writes_before + 1, agent_handle.writeCount());
    try feedBytes(&router, "\x1bz");
    try expectEqual(tui.focus.Focus.menu, router.currentFocus());
    try feedBytes(&router, "\x1b");
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());

    // Directional focus across all four split edges via [c] Settings live apply + save.
    const edges = [_]struct {
        pos: config.SplitPosition,
        toward: vaxis.Key,
        away: vaxis.Key,
        ortho: [2]vaxis.Key,
    }{
        .{ .pos = .bottom, .toward = alt_down, .away = alt_up, .ortho = .{ alt_left, alt_right } },
        .{ .pos = .top, .toward = alt_up, .away = alt_down, .ortho = .{ alt_left, alt_right } },
        .{ .pos = .left, .toward = alt_left, .away = alt_right, .ortho = .{ alt_up, alt_down } },
        .{ .pos = .right, .toward = alt_right, .away = alt_left, .ortho = .{ alt_up, alt_down } },
    };
    for (edges) |edge| {
        try feedBytes(&router, "\x1bz");
        try expectEqual(tui.focus.Focus.menu, router.currentFocus());
        try feedBytes(&router, "c");
        try expectEqual(tui.focus.Focus.dialog, router.currentFocus());
        var guard: usize = 0;
        while (router.splitPosition() != edge.pos and guard < 4) : (guard += 1) {
            try feedBytes(&router, "\x1b[C");
        }
        try expectEqual(edge.pos, router.splitPosition());
        try feedBytes(&router, "s");
        try expectEqual(tui.focus.Focus.agent, router.currentFocus());
        try expectEqual(edge.pos, manager.options.split_position);
        try expect(manager.isSplitVisible());

        const aw = agent_handle.writeCount();
        const sw = split_handle.writeCount();
        try expectEqual(tui.router.Outcome.focus_switched_split, try router.handleKey(edge.toward));
        try expectEqual(terminal.manager.Focus.split, manager.currentFocus());
        try expectEqual(tui.focus.Focus.split, router.currentFocus());
        try expectEqual(tui.router.Outcome.focus_switched_agent, try router.handleKey(edge.away));
        try expectEqual(terminal.manager.Focus.agent, manager.currentFocus());
        try expectEqual(tui.focus.Focus.agent, router.currentFocus());
        for (edge.ortho) |ortho| {
            try expectEqual(tui.router.Outcome.overlay_key_ignored, try router.handleKey(ortho));
            try expectEqual(tui.focus.Focus.agent, router.currentFocus());
        }
        try expectEqual(aw, agent_handle.writeCount());
        try expectEqual(sw, split_handle.writeCount());
    }

    // Guest shortcut from SPLIT returns to SPLIT after toggling the floating VM; Alt+H hides split to AGENT.
    try expectEqual(tui.router.Outcome.focus_switched_split, try router.handleKey(alt_right));
    try expectEqual(tui.focus.Focus.split, router.currentFocus());
    try feedBytes(&router, "\x1bi");
    try expectEqual(tui.focus.Focus.vm, router.currentFocus());
    try feedBytes(&router, "\x1bi");
    try expectEqual(tui.focus.Focus.split, router.currentFocus());
    try expectEqual(terminal.manager.Focus.split, manager.currentFocus());
    try feedBytes(&router, "\x1bh");
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());
    try expect(!manager.isSplitVisible());
    try expect(manager.hasSplitVm());
    try expectEqual(@as(usize, 0), split_handle.writeCount());
}

test "integration E2E TUI-NAV-001.I8 Shift+Tab reverse-cycles every modal tab, mode, and sub-form field" {
    // @integration(TUI-NAV-001.I8#020bb9bb)
    const allocator = std.testing.allocator;
    const sandbox_name = "claude-shifttab-e2e";
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try testAbsPath(&tmp, allocator, "");
    defer allocator.free(root);
    const local_path = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{root});
    defer allocator.free(local_path);
    try tmp.dir.writeFile(io, .{
        .sub_path = "sbxenv.yaml",
        .data = "schemaVersion: 1\nname: claude-shifttab-e2e\nagent: claude\nworkspace: .\nsandboxOptions:\n  writableEnvFiles: false\nenv:\n  FOO: bar\n",
    });

    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[]",
        .approvals_json = "[]",
        .policy_ls_json = "{\"rules\":[]}",
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
        .secrets_json = "{\"secrets\":[],\"custom_secrets\":[],\"shadowed_services\":[],\"env_only_count\":0}",
        .skills_ls_json = "{\"store\":\"/tmp/store\",\"skills\":[\"frontend-design\"]}",
        .events_json = "",
    });
    const sx = fake.asBackend();
    const worker = try sandbox.events.EventWorker.start(allocator, sx, .{
        .sandbox_name = sandbox_name,
        .io = io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 10,
        .max_backoff_ms = 20,
        .terminate_timeout_ms = 100,
    });
    defer {
        worker.stopAndJoin();
        worker.deinit();
    }
    var waited: usize = 0;
    while (waited < 3000) : (waited += 5) {
        if (worker.summary().initialized) break;
        sleepMs(5);
    }

    var port = TestTerminalPort{};
    var router = try tui.router.Router.init(allocator, .{
        .terminal = port.port(),
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();

    var osc_rec = RecordingOscWriter{};
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{
        .agent = "claude",
        .sandbox = sandbox_name,
        .writer = osc_rec.port(),
    });
    defer osc.deinit();
    var bar = tui.status_bar.StatusBarState{ .sandbox_name = sandbox_name, .agent_name = "claude" };

    var network_dialogs = network.network_dialog.SessionDialogs.init();
    defer network_dialogs.deinit();
    var session_secrets = secrets.dialog.SessionSecretsDialog.init(.{ .io = io, .local_path = local_path });
    defer session_secrets.deinit();
    var session_folders = folders.folders_dialog.SessionFoldersDialog.init(.{ .io = io, .local_path = local_path });
    defer session_folders.deinit();
    var session_editor = folders.editor_dialog.SessionEditorDialog.init(.{ .io = io, .local_path = local_path });
    defer session_editor.deinit();
    var session_skills = skills.dialog.SessionSkillsDialog.init(.{ .io = io, .local_path = local_path, .sandbox_active = true });
    defer session_skills.deinit();
    var provider_impl = AllDialogsProvider{
        .network = network_dialogs.provider(),
        .secrets = session_secrets.provider(),
        .folders = session_folders.provider(),
        .editor = session_editor.provider(),
        .skills = session_skills.provider(),
    };
    const provider = provider_impl.provider();

    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = sx,
        .worker = worker,
        .sandbox_name = sandbox_name,
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
        .local_sbxenv_path = local_path,
        .io = io,
    };
    var overlay = tui.session.OverlayState{
        .worker = worker,
        .osc2_ctl = &osc,
        .provider = &provider,
        .dialog_host = &host,
    };
    defer overlay.deinit();
    router.overlay = overlay.sink();

    // Approvals & Notifs: Shift+Tab toggles focus between Approvals and Feed.
    try feedBytes(&router, "\x1bm");
    try feedBytes(&router, "a");
    try expectEqual(tui.focus.DialogKind.approvals, router.focus.dialog.?.kind);
    try expect(network_dialogs.notifs != null);
    try expectEqual(network.notifs_dialog.Section.approvals, network_dialogs.notifs.?.section);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(network.notifs_dialog.Section.feed, network_dialogs.notifs.?.section);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(network.notifs_dialog.Section.approvals, network_dialogs.notifs.?.section);
    try feedBytes(&router, "\x1b");
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());

    // Network: Shift+Tab reverse-cycles Connections -> Approvals -> Active Rules -> Connections and manual mode.
    try feedBytes(&router, "\x1bm");
    try feedBytes(&router, "n");
    try expectEqual(tui.focus.DialogKind.network, router.focus.dialog.?.kind);
    try expect(network_dialogs.network != null);
    try expectEqual(network.network_dialog.Section.connections, network_dialogs.network.?.section);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(network.network_dialog.Section.approvals, network_dialogs.network.?.section);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(network.network_dialog.Section.rules, network_dialogs.network.?.section);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(network.network_dialog.Section.connections, network_dialogs.network.?.section);
    try feedBytes(&router, "m");
    try expectEqual(network.network_dialog.Layer.sub_form, network_dialogs.network.?.layer);
    try expectEqual(sandbox.backend.Decision.allow, network_dialogs.network.?.manual_mode);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(sandbox.backend.Decision.deny, network_dialogs.network.?.manual_mode);
    try feedBytes(&router, "\x1b");
    try expectEqual(network.network_dialog.Layer.root, network_dialogs.network.?.layer);
    try feedBytes(&router, "\x1b");
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());

    // Secrets: Shift+Tab reverse-cycles fields in the Add form without mutating the mode.
    try feedBytes(&router, "\x1bm");
    try feedBytes(&router, "s");
    try expectEqual(tui.focus.DialogKind.secrets, router.focus.dialog.?.kind);
    try expect(session_secrets.dialog != null);
    try feedBytes(&router, "a");
    try expectEqual(secrets.dialog.Layer.add_form, session_secrets.dialog.?.layer);
    try expectEqual(secrets.dialog.AddField.service, session_secrets.dialog.?.form.field);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(secrets.dialog.AddMode.static, session_secrets.dialog.?.form.mode);
    try expectEqual(secrets.dialog.AddField.mode, session_secrets.dialog.?.form.field);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(secrets.dialog.AddField.secret, session_secrets.dialog.?.form.field);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(secrets.dialog.AddField.service, session_secrets.dialog.?.form.field);
    try feedBytes(&router, "\t\tc");
    try expectEqual(secrets.dialog.AddMode.command, session_secrets.dialog.?.form.mode);
    try expectEqual(secrets.dialog.AddField.service, session_secrets.dialog.?.form.field);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(secrets.dialog.AddMode.command, session_secrets.dialog.?.form.mode);
    try expectEqual(secrets.dialog.AddField.mode, session_secrets.dialog.?.form.field);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(secrets.dialog.AddMode.command, session_secrets.dialog.?.form.mode);
    try expectEqual(secrets.dialog.AddField.refresh, session_secrets.dialog.?.form.field);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(secrets.dialog.AddField.command, session_secrets.dialog.?.form.field);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(secrets.dialog.AddField.service, session_secrets.dialog.?.form.field);
    try feedBytes(&router, "\x1b");
    try expectEqual(secrets.dialog.Layer.root, session_secrets.dialog.?.layer);
    try feedBytes(&router, "\x1b");
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());

    // Folders: Shift+Tab reverse-cycles mount fields Host path <- Read-only <- Target <- Host path.
    try feedBytes(&router, "\x1bm");
    try feedBytes(&router, "f");
    try expectEqual(tui.focus.DialogKind.folders, router.focus.dialog.?.kind);
    try expect(session_folders.dialog != null);
    try feedBytes(&router, "a");
    try expectEqual(folders.folders_dialog.Layer.add_form, session_folders.dialog.?.layer);
    try expectEqual(folders.folders_dialog.AddField.host_path, session_folders.dialog.?.form.field);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(folders.folders_dialog.AddField.read_only, session_folders.dialog.?.form.field);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(folders.folders_dialog.AddField.target_path, session_folders.dialog.?.form.field);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(folders.folders_dialog.AddField.host_path, session_folders.dialog.?.form.field);
    try feedBytes(&router, "\x1b");
    try expectEqual(folders.folders_dialog.Layer.root, session_folders.dialog.?.layer);
    try feedBytes(&router, "\x1b");
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());

    // Skills: Shift+Tab reverse-cycles Add-from-Git fields Repo <- Skills filter <- Overwrite <- Repo.
    try feedBytes(&router, "\x1bm");
    try feedBytes(&router, "k");
    try expectEqual(tui.focus.DialogKind.skills, router.focus.dialog.?.kind);
    try expect(session_skills.dialog != null);
    try feedBytes(&router, "a");
    try expectEqual(skills.dialog.Layer.add_form, session_skills.dialog.?.layer);
    try expectEqual(skills.dialog.AddField.repository, session_skills.dialog.?.form.field);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(skills.dialog.AddField.overwrite, session_skills.dialog.?.form.field);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(skills.dialog.AddField.skills_filter, session_skills.dialog.?.form.field);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(skills.dialog.AddField.repository, session_skills.dialog.?.form.field);
    try feedBytes(&router, "\x1b");
    try expectEqual(skills.dialog.Layer.root, session_skills.dialog.?.layer);
    try feedBytes(&router, "\x1b");
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());

    // Editor: Shift+Tab reverse-cycles sections 1 -> 4 -> 3 -> 2 -> 1; Left/Right/h/l cycle Runtime sub-tabs.
    try feedBytes(&router, "\x1bm");
    try feedBytes(&router, "e");
    try expectEqual(tui.focus.DialogKind.editor, router.focus.dialog.?.kind);
    try expect(session_editor.dialog != null);
    try expectEqual(folders.editor_model.Section.identity, session_editor.dialog.?.model.section);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(folders.editor_model.Section.runtime, session_editor.dialog.?.model.section);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(folders.editor_model.Section.network, session_editor.dialog.?.model.section);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(folders.editor_model.Section.options, session_editor.dialog.?.model.section);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(folders.editor_model.Section.identity, session_editor.dialog.?.model.section);
    try feedBytes(&router, "4");
    try expectEqual(folders.editor_model.RuntimeTab.env, session_editor.dialog.?.model.runtime_tab);
    try feedBytes(&router, "\x1b[C");
    try expectEqual(folders.editor_model.RuntimeTab.ports, session_editor.dialog.?.model.runtime_tab);
    try feedBytes(&router, "l");
    try expectEqual(folders.editor_model.RuntimeTab.kits, session_editor.dialog.?.model.runtime_tab);
    try feedBytes(&router, "h");
    try expectEqual(folders.editor_model.RuntimeTab.ports, session_editor.dialog.?.model.runtime_tab);
    try feedBytes(&router, "\x1b[D");
    try expectEqual(folders.editor_model.RuntimeTab.env, session_editor.dialog.?.model.runtime_tab);
    try feedBytes(&router, "\x1b[D");
    try expectEqual(folders.editor_model.RuntimeTab.mcp, session_editor.dialog.?.model.runtime_tab);
    try feedBytes(&router, "\x1b[C");
    try expectEqual(folders.editor_model.RuntimeTab.env, session_editor.dialog.?.model.runtime_tab);
    try feedBytes(&router, "a");
    try expectEqual(folders.editor_dialog.Layer.input_form, session_editor.dialog.?.layer);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(@as(usize, 1), session_editor.dialog.?.form.field);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(@as(usize, 0), session_editor.dialog.?.form.field);
    try feedBytes(&router, "\x1b");
    try expectEqual(folders.editor_dialog.Layer.editor, session_editor.dialog.?.layer);
    {
        var screen = try vaxis.Screen.init(allocator, .{ .rows = 28, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
        defer screen.deinit(allocator);
        try expect(provider.vtable.draw.?(provider.ctx, &host, rootWindow(&screen), .editor));
        const text = try screenText(allocator, &screen);
        defer allocator.free(text);
        try expect(std.mem.indexOf(u8, text, "\u{2190}/\u{2192} or h/l sub-tab") != null);
    }
    // Nested Skills overlay inside Editor also forwards Shift+Tab to reverse-cycle Add-from-Git fields.
    try feedBytes(&router, "2");
    try feedBytes(&router, "k");
    try expectEqual(folders.editor_dialog.Layer.skills_overlay, session_editor.dialog.?.layer);
    try feedBytes(&router, "a");
    try expectEqual(skills.dialog.Layer.add_form, session_editor.dialog.?.skills_dialog.?.layer);
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(skills.dialog.AddField.overwrite, session_editor.dialog.?.skills_dialog.?.form.field);
    try feedBytes(&router, "\x1b");
    try feedBytes(&router, "\x1b");
    try expectEqual(folders.editor_dialog.Layer.editor, session_editor.dialog.?.layer);
    try feedBytes(&router, "\x1b");
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());

    // Settings: Shift+Tab retreats without advancing forward.
    try feedBytes(&router, "\x1bm");
    try feedBytes(&router, "c");
    try expectEqual(tui.focus.DialogKind.settings, router.focus.dialog.?.kind);
    try expect(overlay.settings_dialog != null);
    try expectEqual(@as(usize, 0), overlay.settings_dialog.?.selectedIndex());
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(@as(usize, 0), overlay.settings_dialog.?.selectedIndex());
    try feedBytes(&router, "\t");
    try expectEqual(@as(usize, 1), overlay.settings_dialog.?.selectedIndex());
    try feedBytes(&router, "\x1b[Z");
    try expectEqual(@as(usize, 0), overlay.settings_dialog.?.selectedIndex());
    try feedBytes(&router, "\x1b");
    try expectEqual(tui.focus.Focus.agent, router.currentFocus());
}
