const std = @import("std");
const builtin = @import("builtin");
const security = @import("security");
const config = @import("config");
const sandbox = @import("sandbox");
const vaxis = @import("vaxis");
const pty = @import("pty.zig");
const manager = @import("manager.zig");
const viewport = @import("viewport.zig");
const shell_init = @import("shell_init.zig");
const upgrade = @import("upgrade.zig");
const parse_mod = @import("cli_parse.zig");
const env_mod = @import("cli_env.zig");
const run_mod = @import("cli_runtime.zig");
const support = @import("cli_test_support.zig");
const countToken = support.countToken;
const cli_mod = @import("cli.zig");
const validateAgentName = parse_mod.validateAgentName;
const help_text = parse_mod.help_text;
const parse = parse_mod.parse;
const FolderSpec = parse_mod.FolderSpec;
const resolveFolderMounts = parse_mod.resolveFolderMounts;
const resolveOverlayTempDir = env_mod.resolveOverlayTempDir;
const prepareEnvironment = env_mod.prepareEnvironment;
const TerminalSession = run_mod.TerminalSession;
const SessionRequest = run_mod.SessionRequest;
const SessionRunner = run_mod.SessionRunner;
const TemplatePickerOutcome = run_mod.TemplatePickerOutcome;
const TemplatePickerError = run_mod.TemplatePickerError;
const TemplatePickerRequest = run_mod.TemplatePickerRequest;
const TemplatePicker = run_mod.TemplatePicker;
const EditRequest = run_mod.EditRequest;
const EditOutcome = run_mod.EditOutcome;
const EnvEditor = run_mod.EnvEditor;
const PolicySyncRequest = run_mod.PolicySyncRequest;
const PolicySyncer = run_mod.PolicySyncer;
const runCli = run_mod.runCli;
const FixedStr = support.FixedStr;
const TestTrace = support.TestTrace;
const FakeEnvStore = support.FakeEnvStore;
const FakeListBackend = support.FakeListBackend;
const PipePair = support.PipePair;
const RunCapture = support.RunCapture;
const HostPty = support.HostPty;
const expectSameTermios = support.expectSameTermios;
const writeAllFdBlocking = support.writeAllFdBlocking;
const sleepMsLocal = support.sleepMsLocal;
const expectArgvEquals = support.expectArgvEquals;
const TestSpawner = support.TestSpawner;

const TemplatePickerStub = struct {
    calls: usize = 0,
    outcome: TemplatePickerOutcome = .cancelled,

    fn pick(
        ctx: ?*anyopaque,
        _: std.mem.Allocator,
        _: TemplatePickerRequest,
    ) TemplatePickerError!TemplatePickerOutcome {
        const self: *TemplatePickerStub = @ptrCast(@alignCast(ctx.?));
        self.calls += 1;
        return self.outcome;
    }

    fn picker(self: *TemplatePickerStub) TemplatePicker {
        return .{ .ctx = self, .vtable = &vtable };
    }

    const vtable = TemplatePicker.VTable{ .pick = pick };
};

const SignalSender = struct {
    signal: std.posix.SIG,
    wait_flag: *const std.atomic.Value(bool),
    master_fd: c_int = -1,
    input_bytes: ?[]const u8 = null,
    delay_ms: u64 = 120,

    fn run(self: *SignalSender) void {
        var waited: u64 = 0;
        while (!self.wait_flag.load(.acquire) and waited < 3000) : (waited += 2) {
            sleepMsLocal(2);
        }
        if (self.input_bytes) |bytes| {
            if (self.master_fd >= 0) writeAllFdBlocking(self.master_fd, bytes);
        }
        sleepMsLocal(self.delay_ms);
        _ = std.c.kill(std.c.getpid(), self.signal);
    }
};

fn dumpPipeNonblocking(fd: c_int, label: []const u8) void {
    var buf: [8192]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        var fds = [_]std.posix.pollfd{.{ .fd = fd, .events = std.posix.POLL.IN, .revents = 0 }};
        const ready = std.posix.poll(&fds, 0) catch break;
        if (ready == 0) break;
        const rc = std.c.read(fd, buf[total..].ptr, buf.len - total);
        if (rc <= 0) break;
        total += @intCast(rc);
    }
    if (total > 0) std.debug.print("[{s} stderr] {s}\n", .{ label, buf[0..total] });
}

fn expectChildAlreadyReaped(pid: std.posix.pid_t) !void {
    if (pid <= 0) return error.TestUnexpectedResult;
    var status: c_int = 0;
    const rc = std.c.waitpid(pid, &status, std.c.W.NOHANG);
    try std.testing.expectEqual(@as(@TypeOf(rc), -1), rc);
    try std.testing.expectEqual(std.posix.E.CHILD, std.posix.errno(rc));
}

test "TRM-IN-001 TRM-CLI-001.S1 enters alternate screen, launches sbx env run with env paths, exits 0" {
    // @integration(TRM-CLI-001.S1#38793af6)
    // @test(TRM-CLI-001.I5#83ec6157)
    // @test(TRM-CLI-001.I6#da9e4326)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setEnvPaths(&.{ "/cfg/templates/base.yaml", "./sbxenv.yaml" });

    var host = try HostPty.open();
    defer host.deinit();
    const before = try host.termiosNow();
    var err_pipe = try PipePair.init();
    defer err_pipe.deinit();

    var spawner = TestSpawner{ .mode = .printf };
    const argv = [_][]const u8{ "perithek", "run", "--name", "s1-box", "--", "--resume" };
    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = err_pipe.fds[1] },
        .base_dir = tmp.dir,
        .env_store = store.asStore(),
        .spawner = spawner.spawner(),
        .loop_budget = 4000,
        .poll_timeout_ms = 10,
    }, &argv);

    if (code != 0) dumpPipeNonblocking(err_pipe.fds[0], "S1");
    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqual(@as(usize, 1), spawner.spawn_count);
    try expectChildAlreadyReaped(spawner.last_pid);
    try expectSameTermios(before, try host.termiosNow());

    // Reconstruct spawner argv slice and verify exact sbx env run contract.
    var spawner_slices: [24][]const u8 = undefined;
    for (spawner.argv[0..spawner.argc], 0..) |*item, i| spawner_slices[i] = item.slice();
    const expected_spawn = [_][]const u8{
        "sbx", "env", "run", "--name", "s1-box", "/cfg/templates/base.yaml", "./sbxenv.yaml", "--", "--resume",
    };
    try expectArgvEquals(spawner_slices[0..spawner.argc], &expected_spawn);

    var master_storage: [65536]u8 = undefined;
    var total: usize = 0;
    var spins: usize = 0;
    while (spins < 50) : (spins += 1) {
        total += host.readMaster(master_storage[total..]);
        if (total > 0 and std.mem.indexOf(u8, master_storage[0..total], TerminalSession.title_clear_sequence) != null) break;
        sleepMsLocal(10);
    }
    const out = master_storage[0..total];
    try std.testing.expect(std.mem.indexOf(u8, out, TerminalSession.enter_sequence) != null);
    const enter_pos = std.mem.indexOf(u8, out, TerminalSession.enter_sequence).?;
    const exit_pos = std.mem.lastIndexOf(u8, out, TerminalSession.exit_sequence) orelse return error.TestUnexpectedResult;
    try std.testing.expect(exit_pos > enter_pos);
    try std.testing.expect(std.mem.indexOf(u8, out, "perithek") != null);
    const clear_pos = std.mem.lastIndexOf(u8, out, TerminalSession.title_clear_sequence).?;
    try std.testing.expect(clear_pos > enter_pos);
}

test "FLD-TPL-001.I1 S3 runCli skips template picker when local sbxenv.yaml exists and launches direct" {
    // @test(FLD-TPL-001.I1#80896148)
    // @integration(FLD-TPL-001.S3#1d77d7f8)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "# perithek-template: zig.yaml\n",
    });

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setEnvPaths(&.{ "/cfg/templates/zig.yaml", "./sbxenv.yaml" });
    var picker = TemplatePickerStub{ .outcome = .selected };

    var host = try HostPty.open();
    defer host.deinit();
    const before = try host.termiosNow();
    var err_pipe = try PipePair.init();
    defer err_pipe.deinit();

    var spawner = TestSpawner{ .mode = .printf };
    const argv = [_][]const u8{ "perithek", "run", "--name", "s3-box" };
    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = err_pipe.fds[1] },
        .base_dir = tmp.dir,
        .env_store = store.asStore(),
        .template_picker = picker.picker(),
        .spawner = spawner.spawner(),
        .loop_budget = 4000,
        .poll_timeout_ms = 10,
    }, &argv);

    if (code != 0) dumpPipeNonblocking(err_pipe.fds[0], "S3");
    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqual(@as(usize, 0), picker.calls);
    try std.testing.expectEqual(@as(usize, 1), spawner.spawn_count);
    try expectChildAlreadyReaped(spawner.last_pid);
    try expectSameTermios(before, try host.termiosNow());

    var spawner_slices: [24][]const u8 = undefined;
    for (spawner.argv[0..spawner.argc], 0..) |*item, i| spawner_slices[i] = item.slice();
    const expected_spawn = [_][]const u8{
        "sbx", "env", "run", "--name", "s3-box", "/cfg/templates/zig.yaml", "./sbxenv.yaml",
    };
    try expectArgvEquals(spawner_slices[0..spawner.argc], &expected_spawn);
}

test "FLD-TPL-001.S4 runCli picker cancel exits 0 with zero writes, zero spawns and restored terminal" {
    // @integration(FLD-TPL-001.S4#04ab428f)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = FakeEnvStore{ .local_exists = false };
    var picker = TemplatePickerStub{ .outcome = .cancelled };

    var host = try HostPty.open();
    defer host.deinit();
    const before = try host.termiosNow();
    var err_pipe = try PipePair.init();
    defer err_pipe.deinit();
    var spawner = TestSpawner{};

    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = err_pipe.fds[1] },
        .base_dir = tmp.dir,
        .env_store = store.asStore(),
        .template_picker = picker.picker(),
        .spawner = spawner.spawner(),
    }, &.{ "perithek", "run" });

    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqual(@as(usize, 1), picker.calls);
    try std.testing.expectEqual(@as(usize, 1), store.read_calls);
    try std.testing.expectEqual(@as(usize, 0), store.write_calls);
    try std.testing.expectEqual(@as(usize, 0), spawner.spawn_count);
    try expectSameTermios(before, try host.termiosNow());
    var master_buf: [1024]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), host.readMaster(&master_buf));
    var err_buf: [2048]u8 = undefined;
    const err_text = try err_pipe.readAll(&err_buf);
    try std.testing.expectEqual(@as(usize, 0), err_text.len);
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(std.testing.io, "sbxenv.yaml", .{}));
}

test "TRM-CLI-001.I2 runCli handles SIGINT/SIGTERM/SIGHUP with teardown, roundtrip I/O, and 128+sig exit" {
    // @test(TRM-CLI-001.I2#a1fe7bf3)
    const allocator = std.testing.allocator;
    const cases = [_]struct { sig: std.posix.SIG, code: u8, send_input: bool }{
        .{ .sig = .INT, .code = 130, .send_input = true },
        .{ .sig = .TERM, .code = 143, .send_input = false },
        .{ .sig = .HUP, .code = 129, .send_input = false },
    };

    for (cases) |case| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();

        var store = FakeEnvStore{ .local_exists = true };
        store.setAgent("claude");
        store.setName("named-sbx");
        store.setEnvPaths(&.{"./sbxenv.yaml"});

        var host = try HostPty.open();
        defer host.deinit();
        const before = try host.termiosNow();
        var err_pipe = try PipePair.init();
        defer err_pipe.deinit();

        var spawner = TestSpawner{ .mode = .cat };
        var sender = SignalSender{
            .signal = case.sig,
            .wait_flag = &spawner.spawned_flag,
            .master_fd = host.master,
            .input_bytes = if (case.send_input) "roundtrip-marker-42\n" else null,
            .delay_ms = 150,
        };
        const thread = try std.Thread.spawn(.{}, SignalSender.run, .{&sender});
        const code = runCli(allocator, .{
            .io = std.testing.io,
            .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = err_pipe.fds[1] },
            .base_dir = tmp.dir,
            .env_store = store.asStore(),
            .spawner = spawner.spawner(),
            .loop_budget = 6000,
            .poll_timeout_ms = 10,
        }, &.{ "perithek", "run" });
        thread.join();

        if (code != case.code) dumpPipeNonblocking(err_pipe.fds[0], "SIGNAL");
        try std.testing.expectEqual(case.code, code);
        try expectChildAlreadyReaped(spawner.last_pid);
        try expectSameTermios(before, try host.termiosNow());

        // Merged sbxenv provides name -> --name omitted when CLI --name absent (I5).
        var sp_slices: [24][]const u8 = undefined;
        for (spawner.argv[0..spawner.argc], 0..) |*item, i| sp_slices[i] = item.slice();
        try std.testing.expectEqual(@as(usize, 0), countToken(sp_slices[0..spawner.argc], "--name"));

        var master_storage: [65536]u8 = undefined;
        var total: usize = 0;
        var spins: usize = 0;
        while (spins < 50) : (spins += 1) {
            total += host.readMaster(master_storage[total..]);
            if (total > 0 and std.mem.indexOf(u8, master_storage[0..total], TerminalSession.exit_sequence) != null) break;
            sleepMsLocal(10);
        }
        const out = master_storage[0..total];
        try std.testing.expect(std.mem.indexOf(u8, out, TerminalSession.enter_sequence) != null);
        try std.testing.expect(std.mem.indexOf(u8, out, TerminalSession.exit_sequence) != null);
        try std.testing.expect(std.mem.indexOf(u8, out, TerminalSession.title_clear_sequence) != null);
        if (case.send_input) {
            try std.testing.expect(std.mem.indexOf(u8, out, "roundtrip-marker-42") != null);
        }
    }
}

test "TRM-CLI-001.E1 interactive launch with non-TTY stdin or stdout exits non-zero with zero escapes" {
    // @test(TRM-CLI-001.E1#ec1c2f04)
    const allocator = std.testing.allocator;

    // Case 1: stdin pipe, stdout TTY -> stdout PTY gets zero bytes.
    {
        var in_pipe = try PipePair.init();
        defer in_pipe.deinit();
        var host = try HostPty.open();
        defer host.deinit();
        var err_pipe = try PipePair.init();
        defer err_pipe.deinit();
        var store = FakeEnvStore{ .local_exists = true };
        var spawner = TestSpawner{};

        const code = runCli(allocator, .{
            .io = std.testing.io,
            .streams = .{ .stdin_fd = in_pipe.fds[0], .stdout_fd = host.slave, .stderr_fd = err_pipe.fds[1] },
            .env_store = store.asStore(),
            .spawner = spawner.spawner(),
        }, &.{ "perithek", "run" });
        try std.testing.expect(code != 0);
        var master_buf: [2048]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 0), host.readMaster(&master_buf));
        var err_buf: [2048]u8 = undefined;
        const err_text = try err_pipe.readAll(&err_buf);
        try std.testing.expect(err_text.len > 0);
        try std.testing.expect(std.mem.indexOf(u8, err_text, "TTY") != null);
        try std.testing.expectEqual(@as(usize, 0), spawner.spawn_count);
        try std.testing.expectEqual(@as(usize, 0), store.read_calls);
    }

    // Case 2: stdin TTY, stdout pipe -> stdout pipe gets zero escape bytes.
    {
        var host = try HostPty.open();
        defer host.deinit();
        var out_pipe = try PipePair.init();
        defer out_pipe.deinit();
        var err_pipe = try PipePair.init();
        defer err_pipe.deinit();

        const code = runCli(allocator, .{
            .io = std.testing.io,
            .streams = .{ .stdin_fd = host.slave, .stdout_fd = out_pipe.fds[1], .stderr_fd = err_pipe.fds[1] },
        }, &.{ "perithek", "run", "--agent", "opencode" });
        try std.testing.expect(code != 0);
        var out_buf: [2048]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 0), (try out_pipe.readAll(&out_buf)).len);
        var err_buf: [2048]u8 = undefined;
        try std.testing.expect((try err_pipe.readAll(&err_buf)).len > 0);
    }
}

test "TRM-CLI-001.E3 runCli invalid sbxenv agent exits non-zero without alternate screen bytes" {
    // @test(TRM-CLI-001.E3#933c7621)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("bad/agent");
    store.setEnvPaths(&.{"./sbxenv.yaml"});

    var host = try HostPty.open();
    defer host.deinit();
    var err_pipe = try PipePair.init();
    defer err_pipe.deinit();
    var spawner = TestSpawner{};

    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = err_pipe.fds[1] },
        .base_dir = tmp.dir,
        .env_store = store.asStore(),
        .spawner = spawner.spawner(),
    }, &.{ "perithek", "run" });
    try std.testing.expect(code != 0);
    var master_buf: [2048]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), host.readMaster(&master_buf));
    var err_buf: [2048]u8 = undefined;
    const err_text = try err_pipe.readAll(&err_buf);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "--agent") != null);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "sbxenv.yaml") != null);
    try std.testing.expectEqual(@as(usize, 0), spawner.spawn_count);
    try std.testing.expectEqual(@as(usize, 0), store.write_calls);
}

test "TRM-PTY-001 startup PTY failure via runCli restores alternate screen and exits non-zero" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setEnvPaths(&.{"./sbxenv.yaml"});

    var host = try HostPty.open();
    defer host.deinit();
    const before = try host.termiosNow();
    var err_pipe = try PipePair.init();
    defer err_pipe.deinit();

    var spawner = TestSpawner{ .mode = .fail_openpty };
    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = err_pipe.fds[1] },
        .base_dir = tmp.dir,
        .env_store = store.asStore(),
        .spawner = spawner.spawner(),
    }, &.{ "perithek", "run" });

    try std.testing.expect(code != 0);
    try expectSameTermios(before, try host.termiosNow());
    var master_storage: [32768]u8 = undefined;
    const n = host.readMaster(&master_storage);
    const out = master_storage[0..n];
    try std.testing.expect(std.mem.indexOf(u8, out, TerminalSession.enter_sequence) != null);
    try std.testing.expect(std.mem.indexOf(u8, out, TerminalSession.exit_sequence) != null);
    var err_buf: [4096]u8 = undefined;
    const err_text = try err_pipe.readAll(&err_buf);
    try std.testing.expect(err_text.len > 0);
}

var test_config_load_calls: usize = 0;

fn countingConfigLoader(
    io: std.Io,
    allocator: std.mem.Allocator,
    env: config.config.Env,
) config.config.Error!config.HostConfig {
    test_config_load_calls += 1;
    return config.config.load(io, allocator, env);
}

test "TRM-CLI-001.I1 and CFG-HST-001.I7 non-wrapper dispatch bypasses config; init wrappers reads only host config" {
    // @test(TRM-CLI-001.I1#6a3c97dd)
    // @test(TRM-CLI-001.I7#202fadd4)
    // @test(CFG-HST-001.I7#707625c5)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Malformed config on disk that MUST never be read for non-wrapper commands.
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const xdg_abs = try std.fmt.allocPrint(allocator, "{s}/xdg", .{root_buf[0..root_n]});
    defer allocator.free(xdg_abs);
    try tmp.dir.createDirPath(std.testing.io, "xdg/perithek");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "xdg/perithek/config.json",
        .data = "{\"host_shortcut\":\"Alt+H\",\"bad_unknown\":1}",
    });

    const Case = struct { argv: []const []const u8, exit_code: u8, config_loads: usize };
    const cases = [_]Case{
        .{ .argv = &.{ "perithek", "--help" }, .exit_code = 0, .config_loads = 0 },
        .{ .argv = &.{ "perithek", "-h" }, .exit_code = 0, .config_loads = 0 },
        .{ .argv = &.{ "perithek", "--version" }, .exit_code = 0, .config_loads = 0 },
        .{ .argv = &.{ "perithek", "run", "--help" }, .exit_code = 0, .config_loads = 0 },
        .{ .argv = &.{ "perithek", "run", "-h" }, .exit_code = 0, .config_loads = 0 },
        .{ .argv = &.{ "perithek", "init", "bash", "--no-wrappers" }, .exit_code = 0, .config_loads = 0 },
        .{ .argv = &.{ "perithek", "init", "zsh", "--no-wrappers" }, .exit_code = 0, .config_loads = 0 },
        .{ .argv = &.{ "perithek", "init", "fish", "--no-wrappers" }, .exit_code = 0, .config_loads = 0 },
        .{ .argv = &.{ "perithek", "completion", "bash" }, .exit_code = 0, .config_loads = 0 },
        .{ .argv = &.{ "perithek", "completion", "zsh" }, .exit_code = 0, .config_loads = 0 },
        .{ .argv = &.{ "perithek", "completion", "fish" }, .exit_code = 0, .config_loads = 0 },
        // Invalid shell invocations still dispatch before config/sbxenv load and exit 2.
        .{ .argv = &.{ "perithek", "init", "powershell" }, .exit_code = 2, .config_loads = 0 },
        .{ .argv = &.{ "perithek", "completion", "tcsh" }, .exit_code = 2, .config_loads = 0 },
        .{ .argv = &.{ "perithek", "init" }, .exit_code = 2, .config_loads = 0 },
        // init with wrappers reads only host config (malformed config fails non-zero).
        .{ .argv = &.{ "perithek", "init", "bash" }, .exit_code = 1, .config_loads = 1 },
        .{ .argv = &.{ "perithek", "init", "zsh" }, .exit_code = 1, .config_loads = 1 },
        .{ .argv = &.{ "perithek", "init", "fish" }, .exit_code = 1, .config_loads = 1 },
    };

    for (cases) |case| {
        test_config_load_calls = 0;
        var store = FakeEnvStore{ .local_exists = true, .fail_read = error.ReadFailed, .fail_write = error.WriteFailed };
        var fake_backend = FakeListBackend{};
        var cap = try RunCapture.init();
        defer cap.deinit();

        const code = cap.run(allocator, .{
            .io = std.testing.io,
            .env = .{ .xdg_config_home = xdg_abs, .home = "" },
            .version = "9.8.7-test",
            .base_dir = tmp.dir,
            .env_store = store.asStore(),
            .backend = fake_backend.asBackend(),
            .config_loader = countingConfigLoader,
        }, case.argv);

        try std.testing.expectEqual(case.exit_code, code);
        try std.testing.expectEqual(case.config_loads, test_config_load_calls);
        try std.testing.expectEqual(@as(usize, 0), store.read_calls);
        try std.testing.expectEqual(@as(usize, 0), store.write_calls);
        try std.testing.expectEqual(@as(usize, 0), fake_backend.list_calls);
        try std.testing.expectEqual(@as(usize, 0), fake_backend.unexpected_calls);

        if (case.exit_code == 0) {
            try std.testing.expect(cap.out.len > 0);
            try std.testing.expectEqual(@as(usize, 0), cap.err.len);
            if (case.argv[1][0] == '-') {
                if (std.mem.eql(u8, case.argv[1], "--version")) {
                    try std.testing.expect(std.mem.indexOf(u8, cap.out, "9.8.7-test") != null);
                } else {
                    try std.testing.expectEqualStrings(help_text, cap.out);
                }
            } else if (std.mem.eql(u8, case.argv[1], "init")) {
                const shell = shell_init.parseShell(case.argv[2]).?;
                try std.testing.expectEqualStrings(shell_init.initScript(shell, false), cap.out);
            } else if (std.mem.eql(u8, case.argv[1], "completion")) {
                try std.testing.expectEqualStrings(shell_init.completionScript(shell_init.parseShell(case.argv[2]).?), cap.out);
            } else if (std.mem.eql(u8, case.argv[1], "run")) {
                try std.testing.expectEqualStrings(help_text, cap.out);
            }
        } else {
            try std.testing.expectEqual(@as(usize, 0), cap.out.len);
            try std.testing.expect(cap.err.len > 0);
        }
    }
}

test "CFG-HST-001.E1 malformed host config fails before terminal init for interactive launch" {
    // @test(CFG-HST-001.E1#ea4f0369)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "xdg/perithek");

    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const xdg_abs = try std.fmt.allocPrint(allocator, "{s}/xdg", .{root_buf[0..root_n]});
    defer allocator.free(xdg_abs);

    const bad_configs = [_][]const u8{
        "{\"bell_alert\":",
        "{\"theme\":\"bogus-theme\"}",
    };
    for (bad_configs) |bad_json| {
        try tmp.dir.writeFile(std.testing.io, .{
            .sub_path = "xdg/perithek/config.json",
            .data = bad_json,
        });
        var store = FakeEnvStore{ .local_exists = true };
        var host = try HostPty.open();
        defer host.deinit();
        const before = try host.termiosNow();
        var err_pipe = try PipePair.init();
        defer err_pipe.deinit();
        var spawner = TestSpawner{};

        test_config_load_calls = 0;
        const code = runCli(allocator, .{
            .io = std.testing.io,
            .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = err_pipe.fds[1] },
            .env = .{ .xdg_config_home = xdg_abs, .home = "" },
            .base_dir = tmp.dir,
            .env_store = store.asStore(),
            .spawner = spawner.spawner(),
            .config_loader = countingConfigLoader,
        }, &.{ "perithek", "run" });

        try std.testing.expect(code != 0);
        try std.testing.expectEqual(@as(usize, 1), test_config_load_calls);
        try std.testing.expectEqual(@as(usize, 0), store.read_calls);
        try std.testing.expectEqual(@as(usize, 0), spawner.spawn_count);
        try expectSameTermios(before, try host.termiosNow());
        var master_buf: [1024]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 0), host.readMaster(&master_buf));
        var err_buf: [2048]u8 = undefined;
        const err_text = try err_pipe.readAll(&err_buf);
        try std.testing.expect(err_text.len > 0);
    }
}

test "TRM-CLI-002.E1 runCli rejects bad shell args with exit 2, stderr usage/shells, and empty stdout" {
    // @test(TRM-CLI-002.E1#e6f1d032)
    // @test(TRM-CLI-002.I1#911f0a8e)
    const allocator = std.testing.allocator;
    const bad_cases = [_][]const []const u8{
        &.{ "perithek", "init" },
        &.{ "perithek", "init", "powershell" },
        &.{ "perithek", "init", "sh" },
        &.{ "perithek", "init", "BASH" },
        &.{ "perithek", "init", "" },
        &.{ "perithek", "init", "--no-wrappers", "bash" },
        &.{ "perithek", "init", "bash", "extra" },
        &.{ "perithek", "init", "bash", "-x" },
        &.{ "perithek", "init", "bash", "--no-wrappers", "--no-wrappers" },
        &.{ "perithek", "completion" },
        &.{ "perithek", "completion", "tcsh" },
        &.{ "perithek", "completion", "zsh", "--no-wrappers" },
        &.{ "perithek", "completion", "fish", "extra" },
    };
    for (bad_cases) |argv| {
        test_config_load_calls = 0;
        var store = FakeEnvStore{};
        var fake_backend = FakeListBackend{};
        var cap = try RunCapture.init();
        defer cap.deinit();
        const code = cap.run(allocator, .{
            .io = std.testing.io,
            .env_store = store.asStore(),
            .backend = fake_backend.asBackend(),
            .config_loader = countingConfigLoader,
        }, argv);

        try std.testing.expectEqual(@as(u8, 2), code);
        try std.testing.expectEqual(@as(usize, 0), cap.out.len);
        try std.testing.expect(std.mem.indexOf(u8, cap.err, "Usage") != null);
        for ([_][]const u8{ "bash", "zsh", "fish" }) |sh| {
            try std.testing.expect(std.mem.indexOf(u8, cap.err, sh) != null);
        }
        try std.testing.expectEqual(@as(usize, 0), test_config_load_calls);
        try std.testing.expectEqual(@as(usize, 0), store.read_calls);
        try std.testing.expectEqual(@as(usize, 0), fake_backend.list_calls);
    }
}

test "TRM-CLI-002.I5 and S1/S2/S3 runCli emits init/completion without TTY, sbx, config, or disk touches" {
    // @test(TRM-CLI-002.I5#c54f2008)
    // @test(TRM-CLI-002.I4#892377dc)
    // @test(TRM-CLI-002.I3#e74adfae)
    // @integration(TRM-CLI-002.S2#7af00eca)
    // @integration(TRM-CLI-002.S1#85c82d26)
    // @integration(TRM-CLI-002.S3#f343c4f5)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const commands = [_][]const []const u8{
        &.{ "perithek", "init", "bash" },
        &.{ "perithek", "init", "bash", "--no-wrappers" },
        &.{ "perithek", "init", "zsh" },
        &.{ "perithek", "init", "zsh", "--no-wrappers" },
        &.{ "perithek", "init", "fish" },
        &.{ "perithek", "init", "fish", "--no-wrappers" },
        &.{ "perithek", "completion", "bash" },
        &.{ "perithek", "completion", "zsh" },
        &.{ "perithek", "completion", "fish" },
    };
    for (commands) |argv| {
        test_config_load_calls = 0;
        var store = FakeEnvStore{};
        var fake_backend = FakeListBackend{};
        var cap = try RunCapture.init();
        defer cap.deinit();

        const code = cap.run(allocator, .{
            .io = std.testing.io,
            .env = .{ .xdg_config_home = "xdg_never_created", .home = "home_never_created" },
            .base_dir = tmp.dir,
            .env_store = store.asStore(),
            .backend = fake_backend.asBackend(),
            .config_loader = countingConfigLoader,
        }, argv);

        const is_init_wrappers = std.mem.eql(u8, argv[1], "init") and argv.len == 3;
        try std.testing.expectEqual(@as(u8, 0), code);
        try std.testing.expectEqual(@as(usize, 0), cap.err.len);
        try std.testing.expectEqual(@as(usize, if (is_init_wrappers) 1 else 0), test_config_load_calls);
        try std.testing.expectEqual(@as(usize, 0), store.read_calls);
        try std.testing.expectEqual(@as(usize, 0), store.write_calls);
        try std.testing.expectEqual(@as(usize, 0), fake_backend.list_calls);
        try std.testing.expectEqual(@as(usize, 0), fake_backend.unexpected_calls);

        const shell = shell_init.parseShell(argv[2]).?;
        if (std.mem.eql(u8, argv[1], "completion") or (argv.len == 4 and std.mem.eql(u8, argv[3], "--no-wrappers"))) {
            try std.testing.expectEqualStrings(shell_init.completionScript(shell), cap.out);
        } else {
            const expected_init = try shell_init.initScriptAlloc(allocator, shell, true, &config.config.default_agents);
            defer allocator.free(expected_init);
            try std.testing.expectEqualStrings(expected_init, cap.out);
        }
    }

    // Zero disk files or directories touched in tmp.dir or config paths.
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(std.testing.io, "xdg_never_created", .{}));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(std.testing.io, "sbxenv.yaml", .{}));
    var count_entries: usize = 0;
    var dir_it = tmp.dir.iterate();
    while (try dir_it.next(std.testing.io)) |_| count_entries += 1;
    try std.testing.expectEqual(@as(usize, 0), count_entries);
}

// ---------------------------------------------------------------------------
// Allocation-failure safety (checkAllAllocationFailures) tests
// ---------------------------------------------------------------------------

test "TRM-CLI-001 allocating parser, folder resolver, and preparer free memory on all OOM paths" {
    // @test(TRM-CLI-001.I4#aead4a1d)
    // @test(TRM-CLI-001.I6#da9e4326)
    const Oom = struct {
        fn parseFn(allocator: std.mem.Allocator) !void {
            var p = try parse(allocator, &.{ "run", "--agent", "claude", "dirA", "--name", "box", "dirB", "dirC", "--", "--resume", "--model", "x" });
            defer p.deinit(allocator);
        }

        fn resolveFn(allocator: std.mem.Allocator, io: std.Io, base_dir: std.Io.Dir, specs: []const FolderSpec, primary: []const u8) !void {
            var r = try resolveFolderMounts(allocator, io, base_dir, specs, primary, null);
            defer r.deinit(allocator);
        }

        fn enterSessionFn(allocator: std.mem.Allocator) !void {
            var host = try HostPty.open();
            defer host.deinit();
            var s = TerminalSession.init(.{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = 2 });
            try s.enter(allocator, "perithek · opencode — claude sandbox window title");
            s.deinit();
        }

        fn prepMergeFn(
            allocator: std.mem.Allocator,
            io: std.Io,
            base_dir: std.Io.Dir,
            folders: []const []const u8,
            create_mode: bool,
        ) !void {
            var local_store = FakeEnvStore{
                .local_exists = !create_mode,
                .write_sets_name = true,
            };
            local_store.setAgent("claude");
            if (!create_mode) local_store.setEnvPaths(&.{"./sbxenv.yaml"});
            var local_backend = FakeListBackend{ .ls_json = null };
            var plan = try prepareEnvironment(allocator, .{
                .io = io,
                .base_dir = base_dir,
                .command = .{ .agent = "claude", .folders = folders, .agent_args = &.{"--resume"} },
                .workdir_basename = "work",
                .store = local_store.asStore(),
                .backend = local_backend.asBackend(),
            });
            defer plan.deinit(allocator);
        }
    };

    try std.testing.checkAllAllocationFailures(std.testing.allocator, Oom.parseFn, .{});
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Oom.enterSessionFn, .{});

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    for ([_][]const u8{ "work", "m0", "m1", "m2" }) |sub| {
        try tmp.dir.createDirPath(std.testing.io, sub);
    }
    var work_dir = try tmp.dir.openDir(std.testing.io, "work", .{});
    defer work_dir.close(std.testing.io);

    const allocator = std.testing.allocator;
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const p0 = try std.fmt.allocPrint(allocator, "{s}/m0", .{root_buf[0..root_n]});
    defer allocator.free(p0);
    const p1 = try std.fmt.allocPrint(allocator, "{s}/m1", .{root_buf[0..root_n]});
    defer allocator.free(p1);
    const p2_path = try std.fmt.allocPrint(allocator, "{s}/m2", .{root_buf[0..root_n]});
    defer allocator.free(p2_path);
    const p2_arg = try std.fmt.allocPrint(allocator, "{s}:ro", .{p2_path});
    defer allocator.free(p2_arg);
    const specs = [_]FolderSpec{
        .{ .host = p0 },
        .{ .host = p1, .target = "/mnt/one" },
        .{ .host = p2_path, .read_only = true },
    };
    try std.testing.checkAllAllocationFailures(
        std.testing.allocator,
        Oom.resolveFn,
        .{ std.testing.io, work_dir, &specs, p0 },
    );

    const folders = [_][]const u8{ p0, p1, p2_arg };
    try std.testing.checkAllAllocationFailures(
        std.testing.allocator,
        Oom.prepMergeFn,
        .{ std.testing.io, work_dir, &folders, false },
    );

    try std.testing.checkAllAllocationFailures(
        std.testing.allocator,
        Oom.prepMergeFn,
        .{ std.testing.io, work_dir, &[_][]const u8{}, true },
    );
}

test "TRM-CLI-001.I4 prepareEnvironment queries real CliSbxBackend argv [sbx ls --no-input --json]" {
    // @test(TRM-CLI-001.I4#aead4a1d)
    const RunnerCapture = struct {
        calls: usize = 0,
        interactive_seen: bool = true,
        argc: usize = 0,
        argv: [8]FixedStr(64) = @splat(.{}),
        exit_code: u8 = 0,
        stdout_text: []const u8 = "[]",
        stderr_text: []const u8 = "daemon not running",

        fn runFn(
            ctx: ?*anyopaque,
            allocator: std.mem.Allocator,
            _: std.Io,
            request: sandbox.cli_adapter.RunRequest,
        ) sandbox.cli_adapter.RawResult {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.calls += 1;
            self.interactive_seen = request.interactive;
            self.argc = @min(request.argv.len, self.argv.len);
            for (request.argv[0..self.argc], 0..) |item, i| self.argv[i].set(item);
            return .{
                .exit_code = self.exit_code,
                .stdout = if (self.exit_code == 0) (allocator.dupe(u8, self.stdout_text) catch null) else null,
                .stderr = if (self.stderr_text.len > 0) (allocator.dupe(u8, self.stderr_text) catch null) else null,
            };
        }
    };

    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "extra_dir");

    // Absent sandbox: adapter returns [], prepare merges folders, argv is exact sbx ls --no-input --json.
    var cap_ok = RunnerCapture{};
    var cli_ok = sandbox.cli_adapter.CliSbxBackend.init(std.testing.io, .{
        .runner = .{ .ctx = &cap_ok, .runFn = RunnerCapture.runFn },
    });
    var store_ok = FakeEnvStore{ .local_exists = true };
    store_ok.setAgent("claude");
    store_ok.setEnvPaths(&.{"./sbxenv.yaml"});
    var plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{ .agent = "claude", .folders = &.{"./extra_dir"} },
        .workdir_basename = "proj",
        .store = store_ok.asStore(),
        .backend = cli_ok.asBackend(),
    });
    defer plan.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), cap_ok.calls);
    try std.testing.expect(!cap_ok.interactive_seen);
    var got: [8][]const u8 = undefined;
    for (cap_ok.argv[0..cap_ok.argc], 0..) |*a, i| got[i] = a.slice();
    try expectArgvEquals(got[0..cap_ok.argc], &.{ "sbx", "ls", "--no-input", "--json" });
    try std.testing.expectEqual(@as(usize, 1), store_ok.write_calls);

    // Sandboxd unreachable through real adapter: non-zero exit maps to non-zero failure and zero writes.
    var cap_err = RunnerCapture{ .exit_code = 1, .stderr_text = "sandboxd unreachable\x1b[31m!" };
    var cli_err = sandbox.cli_adapter.CliSbxBackend.init(std.testing.io, .{
        .runner = .{ .ctx = &cap_err, .runFn = RunnerCapture.runFn },
    });
    var store_err = FakeEnvStore{ .local_exists = true };
    store_err.setAgent("claude");
    store_err.setEnvPaths(&.{"./sbxenv.yaml"});
    var err_pipe = try PipePair.init();
    defer err_pipe.deinit();
    try std.testing.expectError(error.SandboxCheckFailed, prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{ .agent = "claude", .folders = &.{"./extra_dir"} },
        .workdir_basename = "proj",
        .store = store_err.asStore(),
        .backend = cli_err.asBackend(),
        .stderr_fd = err_pipe.fds[1],
    }));
    try std.testing.expectEqual(@as(usize, 0), store_err.write_calls);
    var err_buf: [2048]u8 = undefined;
    const err_text = try err_pipe.readAll(&err_buf);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "sandboxd unreachable") != null);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "\x1b") == null);
}

test "TRM-IN-001 TRM-CLI-001.S2 full runCli persists /data:ro mapping without '.' and launches expected argv" {
    // @integration(TRM-CLI-001.S2#64d3b426)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "data");

    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const data_real = try std.fmt.allocPrint(allocator, "{s}/data", .{root_buf[0..root_n]});
    defer allocator.free(data_real);
    const data_ro_arg = try std.fmt.allocPrint(allocator, "{s}:ro", .{data_real});
    defer allocator.free(data_ro_arg);

    var trace = TestTrace{};
    var store = FakeEnvStore{ .local_exists = true, .trace = &trace };
    store.setAgent("opencode");
    store.setEnvPaths(&.{"./sbxenv.yaml"});
    var fake_backend = FakeListBackend{ .ls_json = "[]", .trace = &trace };

    var host = try HostPty.open();
    defer host.deinit();
    var err_pipe = try PipePair.init();
    defer err_pipe.deinit();
    var spawner = TestSpawner{ .mode = .printf };

    const argv = [_][]const u8{
        "perithek", "run", "--agent", "opencode", "--name", "dev-box", ".", data_ro_arg, "--", "--model", "sonnet",
    };
    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = err_pipe.fds[1] },
        .base_dir = tmp.dir,
        .env_store = store.asStore(),
        .backend = fake_backend.asBackend(),
        .spawner = spawner.spawner(),
        .loop_budget = 4000,
        .poll_timeout_ms = 10,
    }, &argv);

    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqual(@as(usize, 1), store.write_calls);
    try std.testing.expectEqual(@as(usize, 1), store.stored_mounts_len);
    try std.testing.expectEqualStrings(data_real, store.stored_mounts[0].path.slice());
    try std.testing.expect(store.stored_mounts[0].read_only);
    try std.testing.expect(trace.firstIndex(.list_sandboxes).? < trace.firstIndex(.store_write).?);

    var got: [24][]const u8 = undefined;
    for (spawner.argv[0..spawner.argc], 0..) |*a, i| got[i] = a.slice();
    try expectArgvEquals(got[0..spawner.argc], &.{
        "sbx", "env", "run", "--name", "dev-box", "./sbxenv.yaml", "--", "--model", "sonnet",
    });
}

test "TRM-CLI-001.I2 full runCli propagates non-zero normal agent exit code and restores terminal" {
    // @test(TRM-CLI-001.I2#a1fe7bf3)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setEnvPaths(&.{"./sbxenv.yaml"});

    var host = try HostPty.open();
    defer host.deinit();
    const before = try host.termiosNow();
    var err_pipe = try PipePair.init();
    defer err_pipe.deinit();
    var spawner = TestSpawner{ .mode = .fake_exit_7 };

    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = err_pipe.fds[1] },
        .base_dir = tmp.dir,
        .env_store = store.asStore(),
        .spawner = spawner.spawner(),
        .loop_budget = 500,
        .poll_timeout_ms = 5,
    }, &.{ "perithek", "run" });

    try std.testing.expectEqual(@as(u8, 7), code);
    try std.testing.expectEqual(@as(usize, 1), spawner.spawn_count);
    try expectSameTermios(before, try host.termiosNow());
    var master_storage: [32768]u8 = undefined;
    const n = host.readMaster(&master_storage);
    const out = master_storage[0..n];
    try std.testing.expect(std.mem.indexOf(u8, out, TerminalSession.enter_sequence) != null);
    try std.testing.expect(std.mem.indexOf(u8, out, TerminalSession.exit_sequence) != null);
    try std.testing.expect(std.mem.indexOf(u8, out, TerminalSession.title_clear_sequence) != null);
}

test "TRM-IN-001 TRM-CLI-001.E3 full runCli present-sandbox folder mismatch prints Folders dialog hint" {
    // @test(TRM-CLI-001.E3#933c7621)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "extra");

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setEnvPaths(&.{"./sbxenv.yaml"});
    var fake_backend = FakeListBackend{
        .ls_json = "[{\"name\":\"present-box\",\"agent\":\"claude\",\"status\":\"running\",\"workspaces\":null,\"ports\":null}]",
    };

    var host = try HostPty.open();
    defer host.deinit();
    var err_pipe = try PipePair.init();
    defer err_pipe.deinit();
    var spawner = TestSpawner{};

    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = err_pipe.fds[1] },
        .base_dir = tmp.dir,
        .env_store = store.asStore(),
        .backend = fake_backend.asBackend(),
        .spawner = spawner.spawner(),
    }, &.{ "perithek", "run", "--name", "present-box", "./extra" });

    try std.testing.expectEqual(@as(u8, 1), code);
    try std.testing.expectEqual(@as(usize, 0), spawner.spawn_count);
    try std.testing.expectEqual(@as(usize, 0), store.write_calls);
    var master_buf: [1024]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), host.readMaster(&master_buf));
    var err_buf: [2048]u8 = undefined;
    const err_text = try err_pipe.readAll(&err_buf);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "Folders dialog") != null);
}

// ---------------------------------------------------------------------------
// SL-03 tests: open-ended agents, run syntax, overlays, init config loading
// ---------------------------------------------------------------------------

test "TRM-CLI-001.I1 validateAgentName accepts open-ended bare identifiers" {
    // @test(TRM-CLI-001.I1#6a3c97dd)
    const valid = [_][]const u8{
        "claude", "opencode", "vibe",         "pi", "codex", "gemini-2.5", "a", "Z",
        "0",      "9agent",   "my-agent_1.2",
    };
    for (valid) |name| try std.testing.expect(validateAgentName(name));

    var max_buf: [63]u8 = @splat('a');
    max_buf[0] = '9';
    try std.testing.expect(validateAgentName(max_buf[0..]));
    var too_long: [64]u8 = @splat('a');
    try std.testing.expect(!validateAgentName(too_long[0..]));

    const invalid = [_][]const u8{
        "",            "-claude",   ".claude",   "_claude",
        "has space",   "a/b",       "a:b",       "a;b",
        "a$b",         "a'b",       "a\"b",      "a\\b",
        "caf\xc3\xa9", "bad\nname", "bad\tname", "bad\x1bname",
        "bad\x00name",
    };
    for (invalid) |name| try std.testing.expect(!validateAgentName(name));
}

test "TRM-CLI-001.I1 property: validateAgentName matches open-ended bare identifier grammar" {
    // @test(TRM-CLI-001.I1#6a3c97dd)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(_: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const alphabet = "abzAZ09._- /:;$\"'\\\x00\x1b\xc3\xa9\n\t";
            var buf: [80]u8 = undefined;
            const n = rng.intRangeAtMost(usize, 0, 70);
            for (0..n) |i| buf[i] = alphabet[rng.uintLessThan(usize, alphabet.len)];
            const sample = buf[0..n];
            var expected = sample.len >= 1 and sample.len <= 63;
            if (expected and !std.ascii.isAlphanumeric(sample[0])) expected = false;
            if (expected) {
                for (sample[1..]) |c| {
                    if (!(std.ascii.isAlphanumeric(c) or c == '.' or c == '_' or c == '-')) {
                        expected = false;
                        break;
                    }
                }
            }
            try std.testing.expectEqual(expected, validateAgentName(sample));
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "TRM-CLI-001.I1 parse run syntax with -a/--agent, --name, folders, and -- args" {
    // @test(TRM-CLI-001.I1#6a3c97dd)
    // @test(TRM-CLI-001.I5#83ec6157)
    // @test(TRM-CLI-001.I6#da9e4326)
    const allocator = std.testing.allocator;

    var bare = try parse(allocator, &.{"run"});
    defer bare.deinit(allocator);
    switch (bare.command) {
        .run => |r| {
            try std.testing.expect(r.agent == null);
            try std.testing.expect(r.cli_name == null);
            try std.testing.expectEqual(@as(usize, 0), r.folders.len);
            try std.testing.expectEqual(@as(usize, 0), r.agent_args.len);
        },
        else => return error.TestUnexpectedResult,
    }

    var short = try parse(allocator, &.{ "run", "-a", "vibe" });
    defer short.deinit(allocator);
    switch (short.command) {
        .run => |r| try std.testing.expectEqualStrings("vibe", r.agent.?),
        else => return error.TestUnexpectedResult,
    }

    var full = try parse(allocator, &.{ "run", "--agent", "gemini-2.5", "--name", "dev-box", ".", "/data:ro", "--", "--model", "sonnet", "--resume" });
    defer full.deinit(allocator);
    switch (full.command) {
        .run => |r| {
            try std.testing.expectEqualStrings("gemini-2.5", r.agent.?);
            try std.testing.expectEqualStrings("dev-box", r.cli_name.?);
            try expectArgvEquals(r.folders, &.{ ".", "/data:ro" });
            try expectArgvEquals(r.agent_args, &.{ "--model", "sonnet", "--resume" });
        },
        else => return error.TestUnexpectedResult,
    }

    var trailing = try parse(allocator, &.{ "run", "--agent", "pi", "--" });
    defer trailing.deinit(allocator);
    switch (trailing.command) {
        .run => |r| {
            try std.testing.expectEqualStrings("pi", r.agent.?);
            try std.testing.expectEqual(@as(usize, 0), r.agent_args.len);
        },
        else => return error.TestUnexpectedResult,
    }

    var help = try parse(allocator, &.{ "run", "--agent", "vibe", "--help" });
    defer help.deinit(allocator);
    try std.testing.expect(help.command == .help);

    var passthrough_help = try parse(allocator, &.{ "run", "--agent", "vibe", "--", "--help" });
    defer passthrough_help.deinit(allocator);
    switch (passthrough_help.command) {
        .run => |r| try expectArgvEquals(r.agent_args, &.{"--help"}),
        else => return error.TestUnexpectedResult,
    }
}

test "TRM-CLI-001.E2 parse and runCli reject old top-level agents and bad -a/--agent with exit 2" {
    // @test(TRM-CLI-001.E2#9cf8712b)
    // @test(TRM-CLI-001.I1#6a3c97dd)
    const allocator = std.testing.allocator;

    try std.testing.expectError(error.UnknownCommand, parse(allocator, &.{"claude"}));
    try std.testing.expectError(error.UnknownCommand, parse(allocator, &.{"opencode"}));
    try std.testing.expectError(error.UnknownCommand, parse(allocator, &.{"vibe"}));
    try std.testing.expectError(error.MissingCommand, parse(allocator, &.{}));
    try std.testing.expectError(error.MissingCommand, parse(allocator, &.{"--"}));
    try std.testing.expectError(error.UnknownFlag, parse(allocator, &.{"--bogus"}));
    try std.testing.expectError(error.UnknownFlag, parse(allocator, &.{ "run", "-x" }));
    try std.testing.expectError(error.UnknownFlag, parse(allocator, &.{ "run", "--force" }));
    try std.testing.expectError(error.MissingNameValue, parse(allocator, &.{ "run", "--name" }));
    try std.testing.expectError(error.MissingNameValue, parse(allocator, &.{ "run", "--name", "--" }));
    try std.testing.expectError(error.MissingAgentValue, parse(allocator, &.{ "run", "-a" }));
    try std.testing.expectError(error.MissingAgentValue, parse(allocator, &.{ "run", "--agent" }));
    try std.testing.expectError(error.MissingAgentValue, parse(allocator, &.{ "run", "--agent", "--" }));
    try std.testing.expectError(error.MissingAgentValue, parse(allocator, &.{ "run", "-a", "-claude" }));
    try std.testing.expectError(error.MissingAgentValue, parse(allocator, &.{ "run", "--agent", "" }));
    try std.testing.expectError(error.InvalidAgentName, parse(allocator, &.{ "run", "--agent", "bad name" }));
    try std.testing.expectError(error.InvalidAgentName, parse(allocator, &.{ "run", "-a", "bad/slash" }));
    try std.testing.expectError(error.InvalidAgentName, parse(allocator, &.{ "run", "-a", "a:b" }));

    const e2_cases = [_][]const []const u8{
        &.{"perithek"},
        &.{ "perithek", "claude" },
        &.{ "perithek", "opencode" },
        &.{ "perithek", "unknown-agent" },
        &.{ "perithek", "--bogus" },
        &.{ "perithek", "run", "--force" },
        &.{ "perithek", "run", "--agent" },
        &.{ "perithek", "run", "-a" },
        &.{ "perithek", "run", "--agent", "-bad" },
        &.{ "perithek", "run", "--agent", "bad name" },
        &.{ "perithek", "run", "-a", "bad/slash" },
        &.{ "perithek", "run", "--name" },
        &.{ "perithek", "run", "--name", "--" },
    };
    for (e2_cases) |argv| {
        var store = FakeEnvStore{};
        var cap = try RunCapture.init();
        defer cap.deinit();
        const code = cap.run(allocator, .{
            .io = std.testing.io,
            .env_store = store.asStore(),
        }, argv);
        try std.testing.expectEqual(@as(u8, 2), code);
        try std.testing.expectEqual(@as(usize, 0), cap.out.len);
        try std.testing.expect(std.mem.indexOf(u8, cap.err, "Usage") != null);
        try std.testing.expect(std.mem.indexOf(u8, cap.err, "run") != null);
        try std.testing.expect(std.mem.indexOf(u8, cap.err, "--agent") != null);
        try std.testing.expectEqual(@as(usize, 0), store.read_calls);
        try std.testing.expectEqual(@as(usize, 0), store.write_calls);
    }
}

test "TRM-CLI-001.I7 and S3 CLI agent differing from sbxenv writes 0600 overlay last and cleans up" {
    // @test(TRM-CLI-001.I7#202fadd4)
    // @integration(TRM-CLI-001.S3#8e558ee6)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "tmp_overlays");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "schemaVersion: 1\nagent: claude\nworkspace: .\n",
    });
    const sentinel = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(65536));
    defer allocator.free(sentinel);

    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const temp_dir = try std.fmt.allocPrint(allocator, "{s}/tmp_overlays", .{root_buf[0..root_n]});
    defer allocator.free(temp_dir);
    const local_path = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{root_buf[0..root_n]});
    defer allocator.free(local_path);

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setName("box-name");
    store.setEnvPaths(&.{local_path});

    var plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .local_path = local_path,
        .command = .{ .agent = "opencode" },
        .workdir_basename = "proj",
        .store = store.asStore(),
        .temp_dir = temp_dir,
    });

    try std.testing.expectEqualStrings("opencode", plan.resolved_agent);
    try std.testing.expectEqual(@as(usize, 0), store.write_calls);
    try std.testing.expectEqual(@as(usize, 2), plan.snapshot.env_paths.len);
    try std.testing.expectEqualStrings(local_path, plan.snapshot.env_paths[0]);
    const overlay_path = plan.overlay_path.?;
    try std.testing.expectEqualStrings(overlay_path, plan.snapshot.env_paths[1]);
    try std.testing.expect(std.mem.startsWith(u8, overlay_path, temp_dir));

    const overlay_bytes = try tmp.dir.readFileAlloc(std.testing.io, overlay_path, allocator, .limited(65536));
    defer allocator.free(overlay_bytes);
    try std.testing.expectEqualStrings("schemaVersion: \"1\"\nagent: \"opencode\"\n", overlay_bytes);
    const st = try tmp.dir.statFile(std.testing.io, overlay_path, .{});
    try std.testing.expectEqual(@as(std.posix.mode_t, 0o600), st.permissions.toMode() & 0o777);

    // Local sbxenv.yaml is untouched.
    const local_after = try tmp.dir.readFileAlloc(std.testing.io, local_path, allocator, .limited(65536));
    defer allocator.free(local_after);
    try std.testing.expectEqualStrings(sentinel, local_after);

    // managerContext consumes resolved_agent.
    const mctx = plan.managerContext(.{ .agent = "opencode" }, "proj", "bash");
    try std.testing.expectEqualStrings("opencode", mctx.agent);
    try std.testing.expectEqual(@as(usize, 2), mctx.env_paths.len);

    const overlay_dup = try allocator.dupe(u8, overlay_path);
    defer allocator.free(overlay_dup);
    plan.deinit(allocator);
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(std.testing.io, overlay_dup, .{}));
}

test "TRM-CLI-001.I1 and I7 overlay double-quotes YAML-special agent names" {
    // @test(TRM-CLI-001.I1#6a3c97dd)
    // @test(TRM-CLI-001.I7#202fadd4)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "tmp_overlays");
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const temp_dir = try std.fmt.allocPrint(allocator, "{s}/tmp_overlays", .{root_buf[0..root_n]});
    defer allocator.free(temp_dir);
    const local_path = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{root_buf[0..root_n]});
    defer allocator.free(local_path);

    const special_names = [_][]const u8{ "true", "null", "123" };
    for (special_names) |name| {
        var store = FakeEnvStore{ .local_exists = true };
        store.setAgent("claude");
        store.setEnvPaths(&.{local_path});

        var plan = try prepareEnvironment(allocator, .{
            .io = std.testing.io,
            .base_dir = tmp.dir,
            .local_path = local_path,
            .command = .{ .agent = name },
            .workdir_basename = "proj",
            .store = store.asStore(),
            .temp_dir = temp_dir,
        });
        defer plan.deinit(allocator);
        try std.testing.expect(plan.overlay_path != null);
        const overlay_path = plan.overlay_path.?;
        const overlay_bytes = try tmp.dir.readFileAlloc(std.testing.io, overlay_path, allocator, .limited(65536));
        defer allocator.free(overlay_bytes);
        const expected = try std.fmt.allocPrint(
            allocator,
            "schemaVersion: \"1\"\nagent: \"{s}\"\n",
            .{name},
        );
        defer allocator.free(expected);
        try std.testing.expectEqualStrings(expected, overlay_bytes);
    }
}

test "TRM-CLI-001.I7 initializing absent sbxenv.yaml with --agent does not create overlay" {
    // @test(TRM-CLI-001.I7#202fadd4)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "tmp_overlays");
    try tmp.dir.createDirPath(std.testing.io, "extra");
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const temp_dir = try std.fmt.allocPrint(allocator, "{s}/tmp_overlays", .{root_buf[0..root_n]});
    defer allocator.free(temp_dir);
    const local_path = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{root_buf[0..root_n]});
    defer allocator.free(local_path);
    const extra_abs = try std.fmt.allocPrint(allocator, "{s}/extra", .{root_buf[0..root_n]});
    defer allocator.free(extra_abs);

    const Case = struct {
        folders: []const []const u8,
        expect_mounts: usize,
    };
    const cases = [_]Case{
        .{ .folders = &.{}, .expect_mounts = 0 },
        .{ .folders = &.{extra_abs}, .expect_mounts = 1 },
    };
    for (cases) |case| {
        var store = FakeEnvStore{ .local_exists = false };
        var fake_backend = FakeListBackend{ .ls_json = "[]" };
        var plan = try prepareEnvironment(allocator, .{
            .io = std.testing.io,
            .base_dir = tmp.dir,
            .local_path = local_path,
            .command = .{ .agent = "vibe", .folders = case.folders },
            .workdir_basename = "proj",
            .store = store.asStore(),
            .backend = fake_backend.asBackend(),
            .temp_dir = temp_dir,
        });
        defer plan.deinit(allocator);

        try std.testing.expectEqual(@as(usize, 1), store.write_calls);
        try std.testing.expect(store.local_exists);
        try std.testing.expectEqual(case.expect_mounts, store.stored_mounts_len);
        try std.testing.expectEqualStrings("vibe", plan.resolved_agent);
        try std.testing.expectEqualStrings("vibe", plan.snapshot.agent.?);
        try std.testing.expect(plan.overlay_path == null);
        try std.testing.expectEqual(@as(usize, 1), plan.snapshot.env_paths.len);
        try std.testing.expectEqualStrings(local_path, plan.snapshot.env_paths[0]);
    }
}

test "TRM-CLI-001.I7 malformed or root TMPDIR falls back to /tmp and overlay cleans up" {
    // @test(TRM-CLI-001.I7#202fadd4)
    const allocator = std.testing.allocator;
    const malformed = [_][]const u8{
        "",    "relative/tmp", ".",           "/",
        "///", "/tmp\x00bad",  "/tmp\x1bbad", "-tmp",
    };
    for (malformed) |bad| {
        var map = try std.testing.environ.createMap(allocator);
        defer map.deinit();
        try map.put("TMPDIR", bad);
        try std.testing.expectEqualStrings("/tmp", resolveOverlayTempDir(null, &map));
    }

    var valid_map = try std.testing.environ.createMap(allocator);
    defer valid_map.deinit();
    try valid_map.put("TMPDIR", "/var/tmp/");
    try std.testing.expectEqualStrings("/var/tmp", resolveOverlayTempDir(null, &valid_map));
    try std.testing.expectEqualStrings("/custom", resolveOverlayTempDir("/custom/", &valid_map));

    var bad_map = try std.testing.environ.createMap(allocator);
    defer bad_map.deinit();
    try bad_map.put("TMPDIR", "/");
    const temp_dir = resolveOverlayTempDir(null, &bad_map);
    try std.testing.expectEqualStrings("/tmp", temp_dir);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setEnvPaths(&.{"./sbxenv.yaml"});
    var plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{ .agent = "opencode" },
        .workdir_basename = "proj",
        .store = store.asStore(),
        .temp_dir = temp_dir,
    });
    const overlay_path = plan.overlay_path.?;
    try std.testing.expect(std.mem.startsWith(u8, overlay_path, "/tmp/perithek-agent-"));
    const overlay_dup = try allocator.dupe(u8, overlay_path);
    defer allocator.free(overlay_dup);
    plan.deinit(allocator);
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().access(std.testing.io, overlay_dup, .{}));
}

test "TRM-CLI-001.I7 overlay skipped when CLI agent matches merged sbxenv.yaml" {
    // @test(TRM-CLI-001.I7#202fadd4)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("vibe");
    store.setEnvPaths(&.{"./sbxenv.yaml"});

    var plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{ .agent = "vibe" },
        .workdir_basename = "proj",
        .store = store.asStore(),
    });
    defer plan.deinit(allocator);
    try std.testing.expectEqualStrings("vibe", plan.resolved_agent);
    try std.testing.expect(plan.overlay_path == null);
    try std.testing.expectEqual(@as(usize, 1), plan.snapshot.env_paths.len);
}

test "TRM-CLI-001.I7 omitted agent resolves from merged sbxenv.yaml" {
    // @test(TRM-CLI-001.I7#202fadd4)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("pi");
    store.setEnvPaths(&.{"./sbxenv.yaml"});

    var plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{},
        .workdir_basename = "proj",
        .store = store.asStore(),
    });
    defer plan.deinit(allocator);
    try std.testing.expectEqualStrings("pi", plan.resolved_agent);
    try std.testing.expect(plan.overlay_path == null);
}

test "TRM-CLI-001.E3 omitted agent with missing or invalid sbxenv agent fails with diagnostic and no writes" {
    // @test(TRM-CLI-001.E3#933c7621)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const Case = struct {
        local_exists: bool,
        agent: ?[]const u8,
    };
    const cases = [_]Case{
        .{ .local_exists = true, .agent = null },
        .{ .local_exists = true, .agent = "bad/agent" },
        .{ .local_exists = true, .agent = "has space" },
        .{ .local_exists = true, .agent = "" },
        .{ .local_exists = false, .agent = null },
        .{ .local_exists = false, .agent = "claude" },
    };
    for (cases) |case| {
        var store = FakeEnvStore{ .local_exists = case.local_exists };
        if (case.agent) |a| store.setAgent(a);
        store.setEnvPaths(&.{"./sbxenv.yaml"});
        var err_pipe = try PipePair.init();
        defer err_pipe.deinit();

        try std.testing.expectError(error.MissingAgent, prepareEnvironment(allocator, .{
            .io = std.testing.io,
            .base_dir = tmp.dir,
            .command = .{},
            .workdir_basename = "proj",
            .store = store.asStore(),
            .stderr_fd = err_pipe.fds[1],
        }));
        var buf: [2048]u8 = undefined;
        const err = try err_pipe.readAll(&buf);
        try std.testing.expect(std.mem.indexOf(u8, err, "--agent") != null);
        try std.testing.expect(std.mem.indexOf(u8, err, "sbxenv.yaml") != null);
        try std.testing.expectEqual(@as(usize, 0), store.write_calls);
    }
}

test "TRM-CLI-001.E3 full runCli missing agent exits non-zero without alternate screen or writes" {
    // @test(TRM-CLI-001.E3#933c7621)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = FakeEnvStore{ .local_exists = true };
    store.setEnvPaths(&.{"./sbxenv.yaml"});

    var host = try HostPty.open();
    defer host.deinit();
    var err_pipe = try PipePair.init();
    defer err_pipe.deinit();
    var spawner = TestSpawner{};

    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = err_pipe.fds[1] },
        .base_dir = tmp.dir,
        .env_store = store.asStore(),
        .spawner = spawner.spawner(),
    }, &.{ "perithek", "run" });
    try std.testing.expect(code != 0);
    try std.testing.expectEqual(@as(usize, 0), spawner.spawn_count);
    try std.testing.expectEqual(@as(usize, 0), store.write_calls);
    var master_buf: [1024]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), host.readMaster(&master_buf));
    var err_buf: [4096]u8 = undefined;
    const err_text = try err_pipe.readAll(&err_buf);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "--agent") != null);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "sbxenv.yaml") != null);
}

test "TRM-CLI-001 allocating prepareEnvironment with overlay is OOM-safe and leaves no temp files" {
    // @test(TRM-CLI-001.I7#202fadd4)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "overlays");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "schemaVersion: 1\nagent: claude\nworkspace: .\n",
    });
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const temp_dir = try std.fmt.allocPrint(allocator, "{s}/overlays", .{root_buf[0..root_n]});
    defer allocator.free(temp_dir);
    const local_path = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{root_buf[0..root_n]});
    defer allocator.free(local_path);

    const Runner = struct {
        fn run(a: std.mem.Allocator, base: std.Io.Dir, local: []const u8, temp: []const u8) !void {
            var store = FakeEnvStore{ .local_exists = true };
            store.setAgent("claude");
            store.setEnvPaths(&.{local});
            var plan = try prepareEnvironment(a, .{
                .io = std.testing.io,
                .base_dir = base,
                .local_path = local,
                .command = .{ .agent = "opencode" },
                .workdir_basename = "proj",
                .store = store.asStore(),
                .temp_dir = temp,
            });
            defer plan.deinit(a);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Runner.run, .{ tmp.dir, local_path, temp_dir });

    var overlays = try tmp.dir.openDir(std.testing.io, "overlays", .{ .iterate = true });
    defer overlays.close(std.testing.io);
    var it = overlays.iterate();
    try std.testing.expect((try it.next(std.testing.io)) == null);
}

test "TRM-CLI-002.I2 and CFG-HST-001.I7 init wrappers loads only config agents; non-wrapper commands touch zero config" {
    // @test(TRM-CLI-002.I2#dd4c08e1)
    // @test(CFG-HST-001.I7#707625c5)
    const allocator = std.testing.allocator;
    const agents = [_][]const u8{ "claude", "vibe" };
    const expected = try shell_init.initScriptAlloc(allocator, .bash, true, &agents);
    defer allocator.free(expected);

    const Loader = struct {
        var calls: usize = 0;
        fn load(
            _: std.Io,
            alloc: std.mem.Allocator,
            env: config.config.Env,
        ) config.config.Error!config.HostConfig {
            calls += 1;
            var cfg = try config.HostConfig.defaults(alloc, env);
            const owned = alloc.alloc([]const u8, 2) catch return error.OutOfMemory;
            var filled: usize = 0;
            errdefer {
                for (owned[0..filled]) |a| alloc.free(a);
                alloc.free(owned);
            }
            for ([_][]const u8{ "claude", "vibe" }, 0..) |name, i| {
                owned[i] = alloc.dupe(u8, name) catch return error.OutOfMemory;
                filled = i + 1;
            }
            for (cfg.agents) |old| alloc.free(old);
            alloc.free(cfg.agents);
            cfg.agents = owned;
            return cfg;
        }
    };

    Loader.calls = 0;
    var store = FakeEnvStore{ .local_exists = true, .fail_read = error.ReadFailed };
    var cap = try RunCapture.init();
    defer cap.deinit();
    const code = cap.run(allocator, .{
        .io = std.testing.io,
        .env_store = store.asStore(),
        .config_loader = Loader.load,
    }, &.{ "perithek", "init", "bash" });
    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqual(@as(usize, 1), Loader.calls);
    try std.testing.expectEqualStrings(expected, cap.out);
    try std.testing.expectEqual(@as(usize, 0), cap.err.len);
    try std.testing.expectEqual(@as(usize, 0), store.read_calls);
    try std.testing.expectEqual(@as(usize, 0), store.write_calls);

    // init --no-wrappers, completion, help, version never call config_loader.
    const bypass = [_][]const []const u8{
        &.{ "perithek", "--help" },
        &.{ "perithek", "-h" },
        &.{ "perithek", "--version" },
        &.{ "perithek", "completion", "bash" },
        &.{ "perithek", "completion", "zsh" },
        &.{ "perithek", "completion", "fish" },
        &.{ "perithek", "init", "bash", "--no-wrappers" },
        &.{ "perithek", "init", "zsh", "--no-wrappers" },
        &.{ "perithek", "init", "fish", "--no-wrappers" },
    };
    for (bypass) |argv| {
        Loader.calls = 0;
        var s = FakeEnvStore{ .local_exists = true, .fail_read = error.ReadFailed };
        var c = try RunCapture.init();
        defer c.deinit();
        const rc = c.run(allocator, .{
            .io = std.testing.io,
            .env_store = s.asStore(),
            .config_loader = Loader.load,
        }, argv);
        try std.testing.expectEqual(@as(u8, 0), rc);
        try std.testing.expectEqual(@as(usize, 0), Loader.calls);
        try std.testing.expectEqual(@as(usize, 0), s.read_calls);
        try std.testing.expectEqual(@as(usize, 0), c.err.len);
        try std.testing.expect(c.out.len > 0);
    }

    // Malformed host config fails init wrappers before any terminal init.
    const FailLoader = struct {
        fn load(
            _: std.Io,
            _: std.mem.Allocator,
            _: config.config.Env,
        ) config.config.Error!config.HostConfig {
            return error.MalformedJson;
        }
    }.load;
    var c2 = try RunCapture.init();
    defer c2.deinit();
    const rc2 = c2.run(allocator, .{
        .io = std.testing.io,
        .config_loader = FailLoader,
    }, &.{ "perithek", "init", "bash" });
    try std.testing.expect(rc2 != 0);
    try std.testing.expectEqual(@as(usize, 0), c2.out.len);
    try std.testing.expect(std.mem.indexOf(u8, c2.err, "MalformedJson") != null);
}

test "TRM-IN-003 TRM-CLI-003 parses upgrade flags and rejects usage before any network call" {
    // @integration(TRM-IN-003#cbf71d0b)
    // @test(TRM-CLI-003.I1#e3949e54)
    // @test(TRM-CLI-003.E2#bd6603d9)
    const allocator = std.testing.allocator;

    var bare = try parse(allocator, &.{"upgrade"});
    defer bare.deinit(allocator);
    switch (bare.command) {
        .upgrade => |u| {
            try std.testing.expect(!u.check);
            try std.testing.expect(u.version == null);
        },
        else => return error.TestUnexpectedResult,
    }

    var pinned = try parse(allocator, &.{ "upgrade", "--check", "--version", "v1.2.3" });
    defer pinned.deinit(allocator);
    switch (pinned.command) {
        .upgrade => |u| {
            try std.testing.expect(u.check);
            try std.testing.expectEqualStrings("v1.2.3", u.version.?);
        },
        else => return error.TestUnexpectedResult,
    }

    var help = try parse(allocator, &.{ "upgrade", "--help" });
    defer help.deinit(allocator);
    try std.testing.expect(help.command == .help);
    try std.testing.expect(std.mem.indexOf(u8, help_text, "perithek upgrade [--check] [--version <tag>]") != null);

    var help_short = try parse(allocator, &.{ "upgrade", "-h" });
    defer help_short.deinit(allocator);
    try std.testing.expect(help_short.command == .help);

    var help_after_flag = try parse(allocator, &.{ "upgrade", "--check", "--help" });
    defer help_after_flag.deinit(allocator);
    try std.testing.expect(help_after_flag.command == .help);

    try std.testing.expectError(error.UpgradeUsage, parse(allocator, &.{ "upgrade", "--version", "-x" }));
    try std.testing.expectError(error.UpgradeUsage, parse(allocator, &.{ "upgrade", "--version" }));
    try std.testing.expectError(error.UpgradeUsage, parse(allocator, &.{ "upgrade", "--bogus" }));
    try std.testing.expectError(error.UpgradeUsage, parse(allocator, &.{ "upgrade", "--version", "-h" }));
    try std.testing.expectError(error.UpgradeUsage, parse(allocator, &.{ "upgrade", "--version", "--help" }));
    try std.testing.expectError(error.UpgradeUsage, parse(allocator, &.{ "upgrade", "--bogus", "--help" }));
    try std.testing.expectError(error.UpgradeUsage, parse(allocator, &.{ "upgrade", "--version", "v0.1.0", "--version", "v0.2.0" }));
    try std.testing.expectError(error.UpgradeUsage, parse(allocator, &.{ "upgrade", "--check", "--check" }));

    // Invalid CLI usage exits 2 with usage on stderr, zero stdout, and zero fetcher calls.
    const bad_argv = [_][]const []const u8{
        &.{ "perithek", "upgrade", "--version", "1.2.3" },
        &.{ "perithek", "upgrade", "--version", "-h" },
        &.{ "perithek", "upgrade", "--version", "--help" },
        &.{ "perithek", "upgrade", "--bogus", "--help" },
        &.{ "perithek", "upgrade", "--version", "v0.1.0", "--version", "v0.2.0" },
        &.{ "perithek", "upgrade", "--check", "--check" },
    };
    for (bad_argv) |argv| {
        var fake = upgrade.FakeFetcher{};
        var cap = try RunCapture.init();
        defer cap.deinit();
        const rc = cap.run(allocator, .{
            .io = std.testing.io,
            .upgrade_fetcher = fake.fetcher(),
            .upgrade_exe_path = "/nonexistent/perithek",
        }, argv);
        try std.testing.expectEqual(@as(u8, 2), rc);
        try std.testing.expectEqual(@as(usize, 0), cap.out.len);
        try std.testing.expect(std.mem.indexOf(u8, cap.err, "perithek upgrade") != null);
        try std.testing.expectEqual(@as(usize, 0), fake.resolve_calls);
        try std.testing.expectEqual(@as(usize, 0), fake.download_calls);
    }
}

test "TRM-IN-003 TRM-CLI-003 dispatches upgrade and --check without a TTY" {
    // @integration(TRM-IN-003#cbf71d0b)
    // @test(TRM-CLI-003.S1#3ac0d7db)
    // @test(TRM-CLI-003.S2#240e9da0)
    // @test(TRM-CLI-003.I7#d0993f51)
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(io, &root_buf);
    const exe_path = try std.fmt.allocPrint(allocator, "{s}/perithek", .{root_buf[0..root_n]});
    defer allocator.free(exe_path);
    try tmp.dir.writeFile(io, .{ .sub_path = "perithek", .data = "OLD-BINARY" });

    const platform = try upgrade.hostPlatform();
    const asset = try upgrade.selectAssetName(allocator, "v0.2.0", platform.os, platform.arch);
    defer allocator.free(asset);

    var flate_buf: [std.compress.flate.max_window_len]u8 = undefined;
    var archive_writer = try std.Io.Writer.Allocating.initCapacity(allocator, 256);
    defer archive_writer.deinit();
    var compress = try std.compress.flate.Compress.init(&archive_writer.writer, &flate_buf, .gzip, .fastest);
    var tw: std.tar.Writer = .{ .underlying_writer = &compress.writer };
    try tw.writeFileBytes("perithek", "CLI-UPGRADED-BINARY", .{ .mode = 0o755 });
    try compress.finish();
    const archive = archive_writer.written();

    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(archive, &digest, .{});
    const hex = std.fmt.bytesToHex(digest, .lower);
    const sums = try std.fmt.allocPrint(allocator, "{s}  {s}\n", .{ hex[0..], asset });
    defer allocator.free(sums);

    var fake = upgrade.FakeFetcher{ .latest_tag = "v0.2.0", .checksums = sums, .archive = archive };
    var cap = try RunCapture.init();
    defer cap.deinit();
    const rc = cap.run(allocator, .{
        .io = io,
        .version = "v0.1.0",
        .upgrade_fetcher = fake.fetcher(),
        .upgrade_exe_path = exe_path,
    }, &.{ "perithek", "upgrade" });
    try std.testing.expectEqual(@as(u8, 0), rc);
    try std.testing.expect(std.mem.indexOf(u8, cap.out, "v0.2.0") != null);
    try std.testing.expectEqual(@as(usize, 0), cap.err.len);
    try std.testing.expectEqual(@as(usize, 2), fake.download_calls);
    const installed = try tmp.dir.readFileAlloc(io, "perithek", allocator, .limited(1024));
    defer allocator.free(installed);
    try std.testing.expectEqualStrings("CLI-UPGRADED-BINARY", installed);

    // --check reports both versions and leaves the binary unchanged.
    var fake_check = upgrade.FakeFetcher{ .latest_tag = "v0.3.0" };
    var cap_check = try RunCapture.init();
    defer cap_check.deinit();
    const rc_check = cap_check.run(allocator, .{
        .io = io,
        .version = "v0.2.0",
        .upgrade_fetcher = fake_check.fetcher(),
        .upgrade_exe_path = exe_path,
    }, &.{ "perithek", "upgrade", "--check" });
    try std.testing.expectEqual(@as(u8, 0), rc_check);
    try std.testing.expect(std.mem.indexOf(u8, cap_check.out, "v0.2.0") != null);
    try std.testing.expect(std.mem.indexOf(u8, cap_check.out, "v0.3.0") != null);
    try std.testing.expectEqual(@as(usize, 0), fake_check.download_calls);
    const still = try tmp.dir.readFileAlloc(io, "perithek", allocator, .limited(1024));
    defer allocator.free(still);
    try std.testing.expectEqualStrings("CLI-UPGRADED-BINARY", still);
}

// ---------------------------------------------------------------------------
// TRM-CLI-004 standalone editor subcommand tests
// ---------------------------------------------------------------------------

const EditEditorStub = struct {
    calls: usize = 0,
    outcome: EditOutcome = .{ .exit = 0 },
    last_path_buf: [std.fs.max_path_bytes]u8 = @splat(0),
    last_path_len: usize = 0,
    templates_buf: [512]u8 = @splat(0),
    templates_len: usize = 0,

    fn run(ctx: ?*anyopaque, _: std.mem.Allocator, request: EditRequest) EditOutcome {
        const self: *EditEditorStub = @ptrCast(@alignCast(ctx.?));
        self.calls += 1;
        const n = @min(request.target_path.len, self.last_path_buf.len);
        @memcpy(self.last_path_buf[0..n], request.target_path[0..n]);
        self.last_path_len = n;
        if (request.templates_dir) |tdir| {
            const m = @min(tdir.len, self.templates_buf.len);
            @memcpy(self.templates_buf[0..m], tdir[0..m]);
            self.templates_len = m;
        }
        return self.outcome;
    }

    fn editor(self: *EditEditorStub) EnvEditor {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn lastPath(self: *const EditEditorStub) []const u8 {
        return self.last_path_buf[0..self.last_path_len];
    }

    const vtable = EnvEditor.VTable{ .run = run };
};

const EditRunnerStub = struct {
    calls: usize = 0,
    local_path_buf: [std.fs.max_path_bytes]u8 = @splat(0),
    local_path_len: usize = 0,
    fresh_sandbox_seen: bool = false,
    had_policy_syncer: bool = false,
    last_policy_local_buf: [std.fs.max_path_bytes]u8 = @splat(0),
    last_policy_local_len: usize = 0,
    workdir_buf: [256]u8 = @splat(0),
    workdir_len: usize = 0,

    fn run(ctx: ?*anyopaque, _: std.mem.Allocator, request: SessionRequest) u8 {
        const self: *EditRunnerStub = @ptrCast(@alignCast(ctx.?));
        self.calls += 1;
        self.fresh_sandbox_seen = request.fresh_sandbox;
        self.had_policy_syncer = request.policy_syncer != null;
        self.workdir_len = @min(request.workdir_basename.len, self.workdir_buf.len);
        @memcpy(self.workdir_buf[0..self.workdir_len], request.workdir_basename[0..self.workdir_len]);
        if (request.local_path.len > 0) {
            const m = @min(request.local_path.len, self.last_policy_local_buf.len);
            @memcpy(self.last_policy_local_buf[0..m], request.local_path[0..m]);
            self.last_policy_local_len = m;
        }
        const n = @min(request.plan.snapshot.env_paths.len, @as(usize, 4));
        if (n > 0) {
            const p = request.plan.snapshot.env_paths[n - 1];
            const m = @min(p.len, self.local_path_buf.len);
            @memcpy(self.local_path_buf[0..m], p[0..m]);
            self.local_path_len = m;
        }
        return 0;
    }

    fn runner(self: *EditRunnerStub) SessionRunner {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn localPath(self: *const EditRunnerStub) []const u8 {
        return self.local_path_buf[0..self.local_path_len];
    }

    fn workdirBasename(self: *const EditRunnerStub) []const u8 {
        return self.workdir_buf[0..self.workdir_len];
    }

    const vtable = SessionRunner.VTable{ .run = run };
};

const PolicySyncStub = struct {
    calls: usize = 0,
    sandbox_buf: [128]u8 = @splat(0),
    sandbox_len: usize = 0,

    fn sync(ctx: ?*anyopaque, _: std.mem.Allocator, request: PolicySyncRequest) void {
        const self: *PolicySyncStub = @ptrCast(@alignCast(ctx.?));
        self.calls += 1;
        const n = @min(request.sandbox_name.len, self.sandbox_buf.len);
        @memcpy(self.sandbox_buf[0..n], request.sandbox_name[0..n]);
        self.sandbox_len = n;
    }

    fn syncer(self: *PolicySyncStub) PolicySyncer {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn sandboxName(self: *const PolicySyncStub) []const u8 {
        return self.sandbox_buf[0..self.sandbox_len];
    }

    const vtable = PolicySyncer.VTable{ .sync = sync };
};

test "TRM-CLI-004.I1 E2 edit grammar defaults path, rejects flags/extra/invalid paths with exit 2" {
    // @test(TRM-CLI-004.I1#b9bb4c09)
    // @test(TRM-CLI-004.E2#eab4a5ae)
    const allocator = std.testing.allocator;
    const expectEqualStrings = std.testing.expectEqualStrings;
    var p0 = try parse(allocator, &.{"edit"});
    defer p0.deinit(allocator);
    try std.testing.expectEqualStrings("./sbxenv.yaml", p0.command.edit.path);
    var p1 = try parse(allocator, &.{ "edit", "/work/custom.yaml" });
    defer p1.deinit(allocator);
    try std.testing.expectEqualStrings("/work/custom.yaml", p1.command.edit.path);
    var p2 = try parse(allocator, &.{ "edit", "./sub/file.yaml" });
    defer p2.deinit(allocator);
    try std.testing.expectEqualStrings("./sub/file.yaml", p2.command.edit.path);

    try std.testing.expectError(error.EditUsage, parse(allocator, &.{ "edit", "--bogus" }));
    try std.testing.expectError(error.EditUsage, parse(allocator, &.{ "edit", "-x" }));
    try std.testing.expectError(error.EditUsage, parse(allocator, &.{ "edit", "one", "two" }));
    try std.testing.expectError(error.EditUsage, parse(allocator, &.{ "edit", "" }));
    try std.testing.expectError(error.EditUsage, parse(allocator, &.{ "edit", "-bad" }));
    try std.testing.expectError(error.EditUsage, parse(allocator, &.{ "edit", "bad\x1bpath" }));

    // Runtime E2: exit code 2, stdout empty, usage on stderr before TTY check.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var out_file = try tmp.dir.createFile(std.testing.io, "out.txt", .{});
    var err_file = try tmp.dir.createFile(std.testing.io, "err.txt", .{});
    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = -1, .stdout_fd = out_file.handle, .stderr_fd = err_file.handle },
        .base_dir = tmp.dir,
    }, &.{ "perithek", "edit", "--unknown" });
    out_file.close(std.testing.io);
    err_file.close(std.testing.io);
    try std.testing.expectEqual(@as(u8, 2), code);
    const out_text = try tmp.dir.readFileAlloc(std.testing.io, "out.txt", allocator, .limited(65536));
    defer allocator.free(out_text);
    const err_text = try tmp.dir.readFileAlloc(std.testing.io, "err.txt", allocator, .limited(65536));
    defer allocator.free(err_text);
    try std.testing.expectEqual(@as(usize, 0), out_text.len);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "perithek edit [path]") != null);
    _ = expectEqualStrings;
}

test "TRM-CLI-004.I2 E1 edit requires interactive TTY, emits sanitized diagnostic and zero files" {
    // @test(TRM-CLI-004.I2#3b5ee5cf)
    // @test(TRM-CLI-004.E1#a603201f)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var stub = EditEditorStub{};
    const cases = [_][]const u8{ "none", "stdin_only", "stdout_only" };
    for (cases) |kind| {
        var out_file = try tmp.dir.createFile(std.testing.io, "out.txt", .{});
        var err_file = try tmp.dir.createFile(std.testing.io, "err.txt", .{});
        var stdin_fd: c_int = -1;
        var stdout_fd: c_int = out_file.handle;
        if (std.mem.eql(u8, kind, "stdin_only")) {
            stdout_fd = -1;
        } else if (std.mem.eql(u8, kind, "stdout_only")) {
            stdin_fd = err_file.handle;
        }
        const code = runCli(allocator, .{
            .io = std.testing.io,
            .streams = .{ .stdin_fd = stdin_fd, .stdout_fd = stdout_fd, .stderr_fd = err_file.handle },
            .base_dir = tmp.dir,
            .env_editor = stub.editor(),
        }, &.{ "perithek", "edit" });
        try std.testing.expectEqual(@as(u8, 1), code);
        try std.testing.expectEqual(@as(usize, 0), stub.calls);
        out_file.close(std.testing.io);
        err_file.close(std.testing.io);
        const out_text = try tmp.dir.readFileAlloc(std.testing.io, "out.txt", allocator, .limited(4096));
        defer allocator.free(out_text);
        const err_text = try tmp.dir.readFileAlloc(std.testing.io, "err.txt", allocator, .limited(4096));
        defer allocator.free(err_text);
        try std.testing.expectEqual(@as(usize, 0), out_text.len);
        try std.testing.expect(std.mem.indexOf(u8, err_text, "TTY on both stdin and stdout") != null);
        try std.testing.expect(std.mem.indexOfScalar(u8, err_text, 0x1b) == null);
    }
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(std.testing.io, "sbxenv.yaml", .{}));
}

test "TRM-CLI-004.I1 I2 I3 I5 edit resolves directory target, invokes hook, and exits without sandbox" {
    // @test(TRM-CLI-004.I1#b9bb4c09)
    // @test(TRM-CLI-004.I2#3b5ee5cf)
    // @test(TRM-CLI-004.I3#e77dd263)
    // @test(TRM-CLI-004.I5#0812e101)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "proj");
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const proj_dir = try std.fmt.allocPrint(allocator, "{s}/proj", .{root_buf[0..root_n]});
    defer allocator.free(proj_dir);
    const expected_target = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{proj_dir});
    defer allocator.free(expected_target);

    var host = try HostPty.open();
    defer host.deinit();
    var stub = EditEditorStub{};
    var fake_backend = FakeListBackend{};
    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = host.slave },
        .base_dir = tmp.dir,
        .env_editor = stub.editor(),
        .backend = fake_backend.asBackend(),
        .config_loader = config.config.load,
    }, &.{ "perithek", "edit", proj_dir });
    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqual(@as(usize, 1), stub.calls);
    try std.testing.expectEqualStrings(expected_target, stub.lastPath());
    try std.testing.expectEqual(@as(usize, 0), fake_backend.unexpected_calls);
    try std.testing.expectEqual(@as(usize, 0), fake_backend.list_calls);
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(std.testing.io, "proj/sbxenv.yaml", .{}));

    // Explicit file path validation bypasses directory join.
    var host2 = try HostPty.open();
    defer host2.deinit();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "proj/custom.yaml", .data = "schemaVersion: 1\n" });
    const custom_path = try std.fmt.allocPrint(allocator, "{s}/custom.yaml", .{proj_dir});
    defer allocator.free(custom_path);
    stub.calls = 0;
    const code2 = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host2.slave, .stdout_fd = host2.slave, .stderr_fd = host2.slave },
        .base_dir = tmp.dir,
        .env_editor = stub.editor(),
    }, &.{ "perithek", "edit", custom_path });
    try std.testing.expectEqual(@as(u8, 0), code2);
    try std.testing.expectEqualStrings(custom_path, stub.lastPath());
}

test "TRM-CLI-004.I4 Ctrl+R save-and-run outcome launches same-process run session" {
    // @test(TRM-CLI-004.I4#430c57f0)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const local = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{root_buf[0..root_n]});
    defer allocator.free(local);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    var host = try HostPty.open();
    defer host.deinit();
    var stub = EditEditorStub{ .outcome = .run };
    var runner = EditRunnerStub{};
    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setName("demo");
    store.setEnvPaths(&.{local});
    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = host.slave },
        .base_dir = tmp.dir,
        .local_path = local,
        .env_editor = stub.editor(),
        .env_store = store.asStore(),
        .session_runner = runner.runner(),
        .workdir_basename_override = "demo",
    }, &.{ "perithek", "edit", local });
    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqual(@as(usize, 1), stub.calls);
    try std.testing.expectEqual(@as(usize, 1), runner.calls);
    try std.testing.expectEqualStrings(local, runner.localPath());
}

test "TRM-CLI-004.I4 Ctrl+R on edit <dir> derives workdir basename from target directory" {
    // @test(TRM-CLI-004.I4#430c57f0)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "proj");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "proj/sbxenv.yaml", .data = "schemaVersion: 1\nname: proj\nagent: claude\nworkspace: .\n" });
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const proj_dir = try std.fmt.allocPrint(allocator, "{s}/proj", .{root_buf[0..root_n]});
    defer allocator.free(proj_dir);
    const target = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{proj_dir});
    defer allocator.free(target);
    var host = try HostPty.open();
    defer host.deinit();
    var stub = EditEditorStub{ .outcome = .run };
    var runner = EditRunnerStub{};
    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setName("proj");
    store.setEnvPaths(&.{target});
    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = host.slave },
        .base_dir = tmp.dir,
        .env_editor = stub.editor(),
        .env_store = store.asStore(),
        .session_runner = runner.runner(),
    }, &.{ "perithek", "edit", proj_dir });
    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqual(@as(usize, 1), runner.calls);
    try std.testing.expectEqualStrings("proj", runner.workdirBasename());
    try std.testing.expectEqualStrings(target, runner.localPath());
}

test "TRM-CLI-004 fresh-sandbox policy sync hook runs only when sandbox is absent" {
    // @test(FLD-POL-001.I6#55163b78)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    var host = try HostPty.open();
    defer host.deinit();
    var runner = EditRunnerStub{};
    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setName("demo");
    store.setEnvPaths(&.{"./sbxenv.yaml"});

    var fresh_backend = FakeListBackend{ .ls_json = "[]" };
    var sync_stub = PolicySyncStub{};
    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = host.slave },
        .base_dir = tmp.dir,
        .env_store = store.asStore(),
        .backend = fresh_backend.asBackend(),
        .policy_syncer = sync_stub.syncer(),
        .session_runner = runner.runner(),
    }, &.{ "perithek", "run", "--agent", "claude" });
    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqual(@as(usize, 1), runner.calls);
    try std.testing.expect(runner.fresh_sandbox_seen);
    try std.testing.expect(runner.had_policy_syncer);
    try std.testing.expectEqualStrings("./sbxenv.yaml", runner.last_policy_local_buf[0..runner.last_policy_local_len]);
    try std.testing.expectEqual(@as(usize, 0), sync_stub.calls);

    // Existing sandbox present: request marks fresh_sandbox=false.
    var existing_backend = FakeListBackend{ .ls_json = "[{\"name\":\"demo\",\"id\":\"sbx-1\",\"agent\":\"claude\",\"status\":\"running\",\"workspaces\":[]}]" };
    var sync_second = PolicySyncStub{};
    var host2 = try HostPty.open();
    defer host2.deinit();
    const code2 = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host2.slave, .stdout_fd = host2.slave, .stderr_fd = host2.slave },
        .base_dir = tmp.dir,
        .env_store = store.asStore(),
        .backend = existing_backend.asBackend(),
        .policy_syncer = sync_second.syncer(),
        .session_runner = runner.runner(),
    }, &.{ "perithek", "run", "--agent", "claude" });
    try std.testing.expectEqual(@as(u8, 0), code2);
    try std.testing.expect(!runner.fresh_sandbox_seen);
    try std.testing.expectEqual(@as(usize, 2), runner.calls);
    try std.testing.expectEqual(@as(usize, 0), sync_second.calls);
}

test "REVIEW-BUG terminal fresh_sandbox skips backend check when local sbxenv is missing" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var host = try HostPty.open();
    defer host.deinit();
    var runner = EditRunnerStub{};
    var store = FakeEnvStore{ .local_exists = false };
    var backend = FakeListBackend{ .ls_json = "[{\"name\":\"claude-demo\",\"id\":\"sbx-1\",\"agent\":\"claude\",\"status\":\"running\",\"workspaces\":[]}]" };
    var sync_stub = PolicySyncStub{};
    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = host.slave },
        .base_dir = tmp.dir,
        .workdir_basename_override = "demo",
        .env_store = store.asStore(),
        .backend = backend.asBackend(),
        .policy_syncer = sync_stub.syncer(),
        .session_runner = runner.runner(),
    }, &.{ "perithek", "run", "--agent", "claude" });
    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqual(@as(usize, 1), runner.calls);
    try std.testing.expectEqual(@as(usize, 1), backend.list_calls);
    try std.testing.expect(!runner.fresh_sandbox_seen);
}
