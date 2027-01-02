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
const Shell = parse_mod.Shell;
const validateAgentName = parse_mod.validateAgentName;
const RunCommand = parse_mod.RunCommand;
const ParseError = parse_mod.ParseError;
const parse = parse_mod.parse;
const WorkspaceMount = parse_mod.WorkspaceMount;
const FolderSpec = parse_mod.FolderSpec;
const parseFolderSpec = parse_mod.parseFolderSpec;
const resolveFolderMounts = parse_mod.resolveFolderMounts;
const defaultEnvStore = env_mod.defaultEnvStore;
const prepareEnvironment = env_mod.prepareEnvironment;
const rawTermios = run_mod.rawTermios;
const TerminalSession = run_mod.TerminalSession;
const SignalGuard = run_mod.SignalGuard;
const runCli = run_mod.runCli;
const TestTrace = support.TestTrace;
const sameMount = support.sameMount;
const FakeEnvStore = support.FakeEnvStore;
const FakeListBackend = support.FakeListBackend;
const PipePair = support.PipePair;
const RunCapture = support.RunCapture;
const HostPty = support.HostPty;
const expectSameTermios = support.expectSameTermios;
const expectArgvEquals = support.expectArgvEquals;
const TestSpawner = support.TestSpawner;

test "TRM-CLI-001.I1 parses run with optional agents and dispatches help/version before --" {
    // @test(TRM-CLI-001.I1#6a3c97dd)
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

    for ([_]struct { text: []const u8, agent: []const u8 }{
        .{ .text = "claude", .agent = "claude" },
        .{ .text = "opencode", .agent = "opencode" },
        .{ .text = "vibe", .agent = "vibe" },
        .{ .text = "pi", .agent = "pi" },
        .{ .text = "gemini-2.5", .agent = "gemini-2.5" },
    }) |case| {
        var p = try parse(allocator, &.{ "run", "--agent", case.text });
        defer p.deinit(allocator);
        switch (p.command) {
            .run => |r| {
                try std.testing.expectEqualStrings(case.agent, r.agent.?);
                try std.testing.expect(r.cli_name == null);
                try std.testing.expectEqual(@as(usize, 0), r.folders.len);
                try std.testing.expectEqual(@as(usize, 0), r.agent_args.len);
            },
            else => return error.TestUnexpectedResult,
        }
        var ps = try parse(allocator, &.{ "run", "-a", case.text });
        defer ps.deinit(allocator);
        switch (ps.command) {
            .run => |r| try std.testing.expectEqualStrings(case.agent, r.agent.?),
            else => return error.TestUnexpectedResult,
        }
    }

    for ([_][]const u8{ "--help", "-h" }) |flag| {
        var p = try parse(allocator, &.{flag});
        defer p.deinit(allocator);
        try std.testing.expect(p.command == .help);
    }
    var v = try parse(allocator, &.{"--version"});
    defer v.deinit(allocator);
    try std.testing.expect(v.command == .version);

    var ch = try parse(allocator, &.{ "run", "--agent", "claude", "--help", "--name" });
    defer ch.deinit(allocator);
    try std.testing.expect(ch.command == .help);

    var cv = try parse(allocator, &.{ "run", "--agent", "opencode", "/tmp", "--version" });
    defer cv.deinit(allocator);
    try std.testing.expect(cv.command == .version);

    var after = try parse(allocator, &.{ "run", "--agent", "claude", "--", "--help", "--version", "-h" });
    defer after.deinit(allocator);
    switch (after.command) {
        .run => |r| {
            try expectArgvEquals(r.agent_args, &.{ "--help", "--version", "-h" });
        },
        else => return error.TestUnexpectedResult,
    }

    var init_h = try parse(allocator, &.{ "init", "--help" });
    defer init_h.deinit(allocator);
    try std.testing.expect(init_h.command == .help);
}

const ReferenceOutcome = union(enum) {
    help,
    version,
    err: ParseError,
    run: struct {
        agent: ?[]const u8,
        cli_name: ?[]const u8,
        folders: [8][]const u8,
        folder_count: usize,
        agent_args: []const []const u8,
    },
};

fn referenceParse(args: []const []const u8) ReferenceOutcome {
    for (args) |tok| {
        if (std.mem.eql(u8, tok, "--")) break;
        if (std.mem.eql(u8, tok, "--help") or std.mem.eql(u8, tok, "-h")) return .help;
        if (std.mem.eql(u8, tok, "--version")) return .version;
    }
    if (args.len == 0) return .{ .err = error.MissingCommand };
    if (std.mem.eql(u8, args[0], "--")) return .{ .err = error.MissingCommand };
    if (args[0].len > 0 and args[0][0] == '-') return .{ .err = error.UnknownFlag };
    if (!std.mem.eql(u8, args[0], "run")) return .{ .err = error.UnknownCommand };

    var out = ReferenceOutcome{ .run = .{
        .agent = null,
        .cli_name = null,
        .folders = undefined,
        .folder_count = 0,
        .agent_args = &.{},
    } };
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const tok = args[i];
        if (std.mem.eql(u8, tok, "--")) {
            out.run.agent_args = args[i + 1 ..];
            return out;
        }
        if (std.mem.eql(u8, tok, "--name")) {
            if (i + 1 >= args.len) return .{ .err = error.MissingNameValue };
            const val = args[i + 1];
            if (val.len == 0 or val[0] == '-') return .{ .err = error.MissingNameValue };
            out.run.cli_name = val;
            i += 1;
            continue;
        }
        if (std.mem.eql(u8, tok, "-a") or std.mem.eql(u8, tok, "--agent")) {
            if (i + 1 >= args.len) return .{ .err = error.MissingAgentValue };
            const val = args[i + 1];
            if (val.len == 0 or val[0] == '-') return .{ .err = error.MissingAgentValue };
            if (!validateAgentName(val)) return .{ .err = error.InvalidAgentName };
            out.run.agent = val;
            i += 1;
            continue;
        }
        if (tok.len > 0 and tok[0] == '-') return .{ .err = error.UnknownFlag };
        if (out.run.folder_count < out.run.folders.len) {
            out.run.folders[out.run.folder_count] = tok;
            out.run.folder_count += 1;
        }
    }
    return out;
}

test "TRM-CLI-001.I1 property: CLI grammar matches independent reference model" {
    // @test(TRM-CLI-001.I1#6a3c97dd)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const token_pool = [_][]const u8{
                "run",      "claude", "opencode", "vibe",      "--agent",  "-a",
                "pi",       "--name", "dev-box",  ".",         "/data:ro", "--",
                "--resume", "--help", "-h",       "--version", "--bogus",
            };
            var storage: [10][]const u8 = undefined;
            const n = rng.intRangeAtMost(usize, 0, storage.len);
            for (0..n) |i| storage[i] = token_pool[rng.uintLessThan(usize, token_pool.len)];
            const args = storage[0..n];

            const expected = referenceParse(args);
            var actual = parse(allocator, args) catch |err| {
                switch (expected) {
                    .err => |exp_err| try std.testing.expectEqual(exp_err, err),
                    else => return err,
                }
                return;
            };
            defer actual.deinit(allocator);

            switch (expected) {
                .help => try std.testing.expect(actual.command == .help),
                .version => try std.testing.expect(actual.command == .version),
                .err => return error.TestUnexpectedResult,
                .run => |exp| {
                    switch (actual.command) {
                        .run => |r| {
                            if (exp.agent) |agent| {
                                try std.testing.expectEqualStrings(agent, r.agent.?);
                            } else {
                                try std.testing.expect(r.agent == null);
                            }
                            if (exp.cli_name) |name| {
                                try std.testing.expectEqualStrings(name, r.cli_name.?);
                            } else {
                                try std.testing.expect(r.cli_name == null);
                            }
                            try expectArgvEquals(r.folders, exp.folders[0..exp.folder_count]);
                            try expectArgvEquals(r.agent_args, exp.agent_args);
                        },
                        else => return error.TestUnexpectedResult,
                    }
                },
            }
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "TRM-CLI-001.I5 and I6 parses --name, folders, and verbatim agent args after --" {
    // @test(TRM-CLI-001.I5#83ec6157)
    // @test(TRM-CLI-001.I6#da9e4326)
    const allocator = std.testing.allocator;

    var p = try parse(allocator, &.{ "run", "--agent", "opencode", "--name", "dev-box", ".", "/data:ro", "/src:/work/src", "--", "--model", "sonnet", "--resume" });
    defer p.deinit(allocator);
    switch (p.command) {
        .run => |r| {
            try std.testing.expectEqualStrings("opencode", r.agent.?);
            try std.testing.expectEqualStrings("dev-box", r.cli_name.?);
            try expectArgvEquals(r.folders, &.{ ".", "/data:ro", "/src:/work/src" });
            try expectArgvEquals(r.agent_args, &.{ "--model", "sonnet", "--resume" });
        },
        else => return error.TestUnexpectedResult,
    }

    var trailing = try parse(allocator, &.{ "run", "--agent", "claude", "--" });
    defer trailing.deinit(allocator);
    switch (trailing.command) {
        .run => |r| {
            try std.testing.expectEqual(@as(usize, 0), r.agent_args.len);
            try std.testing.expectEqual(@as(usize, 0), r.folders.len);
        },
        else => return error.TestUnexpectedResult,
    }

    var verbatim = try parse(allocator, &.{ "run", "--agent", "claude", "folderA", "--", "--name", "--", "run" });
    defer verbatim.deinit(allocator);
    switch (verbatim.command) {
        .run => |r| {
            try expectArgvEquals(r.folders, &.{"folderA"});
            try expectArgvEquals(r.agent_args, &.{ "--name", "--", "run" });
            try std.testing.expect(r.cli_name == null);
        },
        else => return error.TestUnexpectedResult,
    }

    var order = try parse(allocator, &.{ "run", "--agent", "claude", "/a", "--name", "first", "/b" });
    defer order.deinit(allocator);
    switch (order.command) {
        .run => |r| {
            try std.testing.expectEqualStrings("first", r.cli_name.?);
            try expectArgvEquals(r.folders, &.{ "/a", "/b" });
        },
        else => return error.TestUnexpectedResult,
    }
}

test "TRM-CLI-001.E2 parse rejects absent/unknown commands, unknown flags, and missing --name/--agent values" {
    // @test(TRM-CLI-001.E2#9cf8712b)
    const allocator = std.testing.allocator;

    try std.testing.expectError(error.MissingCommand, parse(allocator, &.{}));
    try std.testing.expectError(error.MissingCommand, parse(allocator, &.{"--"}));
    try std.testing.expectError(error.UnknownFlag, parse(allocator, &.{"--bogus"}));
    try std.testing.expectError(error.UnknownFlag, parse(allocator, &.{"-x"}));
    try std.testing.expectError(error.UnknownCommand, parse(allocator, &.{"gemini"}));
    try std.testing.expectError(error.UnknownCommand, parse(allocator, &.{"Claude"}));
    try std.testing.expectError(error.UnknownCommand, parse(allocator, &.{"claude"}));
    try std.testing.expectError(error.UnknownCommand, parse(allocator, &.{"opencode"}));
    try std.testing.expectError(error.UnknownCommand, parse(allocator, &.{"unknowncmd"}));
    try std.testing.expectError(error.UnknownFlag, parse(allocator, &.{ "run", "--force" }));
    try std.testing.expectError(error.UnknownFlag, parse(allocator, &.{ "run", "-n", "foo" }));
    try std.testing.expectError(error.MissingNameValue, parse(allocator, &.{ "run", "--name" }));
    try std.testing.expectError(error.MissingNameValue, parse(allocator, &.{ "run", "--name", "--" }));
    try std.testing.expectError(error.MissingNameValue, parse(allocator, &.{ "run", "--name", "--resume" }));
    try std.testing.expectError(error.MissingNameValue, parse(allocator, &.{ "run", "--name", "" }));
    try std.testing.expectError(error.MissingAgentValue, parse(allocator, &.{ "run", "-a" }));
    try std.testing.expectError(error.MissingAgentValue, parse(allocator, &.{ "run", "--agent" }));
    try std.testing.expectError(error.MissingAgentValue, parse(allocator, &.{ "run", "--agent", "--" }));
    try std.testing.expectError(error.MissingAgentValue, parse(allocator, &.{ "run", "--agent", "" }));
    try std.testing.expectError(error.InvalidAgentName, parse(allocator, &.{ "run", "--agent", "bad name" }));
    try std.testing.expectError(error.InvalidAgentName, parse(allocator, &.{ "run", "-a", "bad/slash" }));

    // E2 cases exit with code 2, print usage to stderr, and write nothing to stdout.
    const e2_cases = [_][]const []const u8{
        &.{"perithek"},
        &.{ "perithek", "claude" },
        &.{ "perithek", "opencode" },
        &.{ "perithek", "unknown-agent" },
        &.{ "perithek", "--bogus" },
        &.{ "perithek", "run", "--force" },
        &.{ "perithek", "run", "--name" },
        &.{ "perithek", "run", "--name", "--" },
        &.{ "perithek", "run", "--name", "-bad" },
        &.{ "perithek", "run", "--agent" },
        &.{ "perithek", "run", "-a", "bad name" },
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

test "TRM-CLI-001.I6 property: arbitrary tokens after first -- pass verbatim" {
    // @test(TRM-CLI-001.I6#da9e4326)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const folder_alphabet = "abc._/xyz01";
            const folder_count = rng.intRangeAtMost(usize, 0, 6);
            var slices: [16][]const u8 = undefined;
            var folder_bufs: [6][24]u8 = undefined;
            slices[0] = "run";
            for (0..folder_count) |i| {
                const n = rng.intRangeAtMost(usize, 1, folder_bufs[i].len);
                for (0..n) |j| folder_bufs[i][j] = folder_alphabet[rng.uintLessThan(usize, folder_alphabet.len)];
                slices[i + 1] = folder_bufs[i][0..n];
            }
            slices[folder_count + 1] = "--";
            var passthrough: [6][]const u8 = undefined;
            const p_count = rng.intRangeAtMost(usize, 0, passthrough.len);
            for (0..p_count) |i| {
                passthrough[i] = switch (rng.uintLessThan(u8, 4)) {
                    0 => "--help",
                    1 => "--name",
                    2 => "--",
                    else => "-p",
                };
                slices[folder_count + 2 + i] = passthrough[i];
            }

            var p = try parse(allocator, slices[0 .. folder_count + 2 + p_count]);
            defer p.deinit(allocator);
            switch (p.command) {
                .run => |r| {
                    try std.testing.expectEqual(folder_count, r.folders.len);
                    for (slices[1 .. folder_count + 1], 0..) |expected_f, i| {
                        try std.testing.expectEqualStrings(expected_f, r.folders[i]);
                    }
                    try expectArgvEquals(r.agent_args, passthrough[0..p_count]);
                },
                else => return error.TestUnexpectedResult,
            }
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "parse supports init/completion grammar and shell errors" {
    const allocator = std.testing.allocator;

    var init_bash = try parse(allocator, &.{ "init", "bash" });
    defer init_bash.deinit(allocator);
    try std.testing.expectEqual(Shell.bash, init_bash.command.init.shell);
    try std.testing.expect(init_bash.command.init.wrappers);

    var init_zsh = try parse(allocator, &.{ "init", "zsh", "--no-wrappers" });
    defer init_zsh.deinit(allocator);
    try std.testing.expectEqual(Shell.zsh, init_zsh.command.init.shell);
    try std.testing.expect(!init_zsh.command.init.wrappers);

    var init_fish = try parse(allocator, &.{ "init", "fish" });
    defer init_fish.deinit(allocator);
    try std.testing.expectEqual(Shell.fish, init_fish.command.init.shell);
    try std.testing.expect(init_fish.command.init.wrappers);

    var c1 = try parse(allocator, &.{ "completion", "bash" });
    defer c1.deinit(allocator);
    try std.testing.expectEqual(Shell.bash, c1.command.completion);
    var c2 = try parse(allocator, &.{ "completion", "zsh" });
    defer c2.deinit(allocator);
    try std.testing.expectEqual(Shell.zsh, c2.command.completion);
    var c3 = try parse(allocator, &.{ "completion", "fish" });
    defer c3.deinit(allocator);
    try std.testing.expectEqual(Shell.fish, c3.command.completion);

    try std.testing.expectError(error.MissingShell, parse(allocator, &.{"init"}));
    try std.testing.expectError(error.InvalidShell, parse(allocator, &.{ "init", "sh" }));
    try std.testing.expectError(error.InvalidShell, parse(allocator, &.{ "init", "BASH" }));
    try std.testing.expectError(error.InvalidShell, parse(allocator, &.{ "init", "--no-wrappers" }));
    try std.testing.expectError(error.UnsupportedShellFlag, parse(allocator, &.{ "init", "bash", "-x" }));
    try std.testing.expectError(error.ExtraShellArg, parse(allocator, &.{ "init", "bash", "extra" }));
    try std.testing.expectError(error.ExtraShellArg, parse(allocator, &.{ "init", "bash", "--no-wrappers", "--no-wrappers" }));
    try std.testing.expectError(error.MissingShell, parse(allocator, &.{"completion"}));
    try std.testing.expectError(error.InvalidShell, parse(allocator, &.{ "completion", "powershell" }));
    try std.testing.expectError(error.UnsupportedShellFlag, parse(allocator, &.{ "completion", "zsh", "--no-wrappers" }));
    try std.testing.expectError(error.ExtraShellArg, parse(allocator, &.{ "completion", "fish", "extra" }));
}

// ---------------------------------------------------------------------------
// Folder mount syntax & realpath validation (TRM-CLI-001.I4, E4)
// ---------------------------------------------------------------------------

test "TRM-CLI-001.I4 parseFolderSpec parses HOST[:TARGET][:ro] grammar strictly" {
    // @test(TRM-CLI-001.I4#aead4a1d)
    const cases = [_]struct { raw: []const u8, host: []const u8, target: ?[]const u8, ro: bool }{
        .{ .raw = "/data", .host = "/data", .target = null, .ro = false },
        .{ .raw = "/data:ro", .host = "/data", .target = null, .ro = true },
        .{ .raw = "/data:/mnt/data", .host = "/data", .target = "/mnt/data", .ro = false },
        .{ .raw = "/data:/mnt/data:ro", .host = "/data", .target = "/mnt/data", .ro = true },
        .{ .raw = ".", .host = ".", .target = null, .ro = false },
        .{ .raw = "../sibling dir", .host = "../sibling dir", .target = null, .ro = false },
    };
    for (cases) |c| {
        const spec = try parseFolderSpec(c.raw);
        try std.testing.expectEqualStrings(c.host, spec.host);
        if (c.target) |t| {
            try std.testing.expectEqualStrings(t, spec.target.?);
        } else {
            try std.testing.expect(spec.target == null);
        }
        try std.testing.expectEqual(c.ro, spec.read_only);
    }

    try std.testing.expectError(error.InvalidFolderSyntax, parseFolderSpec(""));
    try std.testing.expectError(error.InvalidFolderSyntax, parseFolderSpec(":"));
    try std.testing.expectError(error.InvalidFolderSyntax, parseFolderSpec(":ro"));
    try std.testing.expectError(error.InvalidFolderSyntax, parseFolderSpec(":/mnt"));
    try std.testing.expectError(error.InvalidFolderSyntax, parseFolderSpec("/a:/b:c:d"));
    try std.testing.expectError(error.InvalidFolderSyntax, parseFolderSpec("/a:/mnt:rw"));
    try std.testing.expectError(error.InvalidFolderSyntax, parseFolderSpec("/a:/mnt:RO"));
    try std.testing.expectError(error.InvalidTargetPath, parseFolderSpec("/a::ro"));
    try std.testing.expectError(error.InvalidTargetPath, parseFolderSpec("/a:relative"));
    try std.testing.expectError(error.InvalidTargetPath, parseFolderSpec("/a:/mnt/../etc"));
    try std.testing.expectError(error.InvalidFolderSyntax, parseFolderSpec("/a:/mnt:ro:x"));
    try std.testing.expectError(error.InvalidHostPath, parseFolderSpec("-lead"));
    try std.testing.expectError(error.InvalidHostPath, parseFolderSpec("bad\x00nul"));
    try std.testing.expectError(error.InvalidHostPath, parseFolderSpec("bad\x1besc"));
    try std.testing.expectError(error.InvalidHostPath, parseFolderSpec("bad\tcontrol"));
}

test "TRM-CLI-001.I4 resolveFolderMounts realpath, primary dedupe, and mount flags" {
    // @test(TRM-CLI-001.I4#aead4a1d)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "work/sub");
    try tmp.dir.createDirPath(std.testing.io, "extra_a");
    try tmp.dir.createDirPath(std.testing.io, "extra_b");

    var work_dir = try tmp.dir.openDir(std.testing.io, "work", .{});
    defer work_dir.close(std.testing.io);

    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const primary_real = try std.fmt.allocPrint(allocator, "{s}/work", .{root_buf[0..root_n]});
    defer allocator.free(primary_real);
    const extra_a_real = try std.fmt.allocPrint(allocator, "{s}/extra_a", .{root_buf[0..root_n]});
    defer allocator.free(extra_a_real);
    const extra_b_real = try std.fmt.allocPrint(allocator, "{s}/extra_b", .{root_buf[0..root_n]});
    defer allocator.free(extra_b_real);

    const specs = [_]FolderSpec{
        .{ .host = "." },
        .{ .host = primary_real },
        .{ .host = "./sub/.." },
        .{ .host = "../extra_a", .read_only = true },
        .{ .host = "../extra_a", .read_only = true },
        .{ .host = "../extra_b", .target = "/mnt/b", .read_only = true },
        .{ .host = "../extra_a" },
    };
    var resolved = try resolveFolderMounts(allocator, std.testing.io, work_dir, &specs, primary_real, null);
    defer resolved.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 3), resolved.mounts.len);
    try std.testing.expectEqualStrings(extra_a_real, resolved.mounts[0].path);
    try std.testing.expect(resolved.mounts[0].read_only);
    try std.testing.expect(resolved.mounts[0].target == null);
    try std.testing.expectEqualStrings(extra_b_real, resolved.mounts[1].path);
    try std.testing.expectEqualStrings("/mnt/b", resolved.mounts[1].target.?);
    try std.testing.expect(resolved.mounts[1].read_only);
    try std.testing.expectEqualStrings(extra_a_real, resolved.mounts[2].path);
    try std.testing.expect(!resolved.mounts[2].read_only);

    // Symlink to extra_a resolves via realpath to extra_a canonical path.
    try tmp.dir.symLink(std.testing.io, extra_a_real, "work/link_a", .{});
    var symlink_resolved = try resolveFolderMounts(allocator, std.testing.io, work_dir, &.{.{ .host = "link_a", .read_only = true }}, primary_real, null);
    defer symlink_resolved.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), symlink_resolved.mounts.len);
    try std.testing.expectEqualStrings(extra_a_real, symlink_resolved.mounts[0].path);
    try std.testing.expect(symlink_resolved.mounts[0].read_only);

    // Nonexistent host path fails cleanly without partial allocation leaks.
    try std.testing.expectError(
        error.FolderNotFound,
        resolveFolderMounts(allocator, std.testing.io, work_dir, &.{
            .{ .host = "../extra_a" },
            .{ .host = "../definitely_missing_subdir_98765" },
        }, primary_real, null),
    );
    try std.testing.expectError(
        error.InvalidHostPath,
        resolveFolderMounts(allocator, std.testing.io, work_dir, &.{.{ .host = "-bad" }}, primary_real, null),
    );
}

fn buildAgentArgvList(allocator: std.mem.Allocator, context: manager.Context) !manager.OwnedArgv {
    return manager.buildAgentArgv(allocator, context);
}

test "TRM-CLI-001.I5 name precedence and --name passing across env sources" {
    // @test(TRM-CLI-001.I5#83ec6157)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const Case = struct {
        cli_name: ?[]const u8,
        yaml_name: ?[]const u8,
        expected_has_name_flag: bool,
        expected_name_arg: ?[]const u8,
    };
    const cases = [_]Case{
        .{ .cli_name = "cli-box", .yaml_name = "yaml-box", .expected_has_name_flag = true, .expected_name_arg = "cli-box" },
        .{ .cli_name = null, .yaml_name = "yaml-box", .expected_has_name_flag = false, .expected_name_arg = null },
        .{ .cli_name = null, .yaml_name = null, .expected_has_name_flag = true, .expected_name_arg = "opencode-my-app" },
        .{ .cli_name = "cli-only", .yaml_name = null, .expected_has_name_flag = true, .expected_name_arg = "cli-only" },
    };

    for (cases) |case| {
        var store = FakeEnvStore{
            .local_exists = true,
            .env_paths_len = 0,
        };
        store.setAgent("opencode");
        store.setName(case.yaml_name);
        store.setEnvPaths(&.{"./sbxenv.yaml"});

        var plan = try prepareEnvironment(allocator, .{
            .io = std.testing.io,
            .base_dir = tmp.dir,
            .command = .{ .agent = "opencode", .cli_name = case.cli_name },
            .workdir_basename = "My__App",
            .store = store.asStore(),
        });
        defer plan.deinit(allocator);

        const mctx = plan.managerContext(.{ .agent = "opencode", .cli_name = case.cli_name }, "My__App", "bash");
        var argv = try buildAgentArgvList(allocator, mctx);
        defer argv.deinit();
        const slice = argv.slice();
        try std.testing.expectEqualStrings("sbx", slice[0]);
        try std.testing.expectEqualStrings("env", slice[1]);
        try std.testing.expectEqualStrings("run", slice[2]);
        try std.testing.expectEqual(@as(usize, 0), countToken(slice, "--force"));
        if (case.expected_has_name_flag) {
            try std.testing.expectEqual(@as(usize, 1), countToken(slice, "--name"));
            const name_idx = for (slice, 0..) |item, i| {
                if (std.mem.eql(u8, item, "--name")) break i;
            } else return error.TestUnexpectedResult;
            try std.testing.expectEqualStrings(case.expected_name_arg.?, slice[name_idx + 1]);
        } else {
            try std.testing.expectEqual(@as(usize, 0), countToken(slice, "--name"));
        }
    }

    // Invalid explicit or derived names abort before any sandbox check or write.
    const bad_names = [_][]const u8{ "Bad_Name", "default", "a", "trail-", "a..b" };
    for (bad_names) |bad| {
        var store = FakeEnvStore{ .local_exists = true };
        store.setEnvPaths(&.{"./sbxenv.yaml"});
        var fake_backend = FakeListBackend{};
        try std.testing.expectError(error.InvalidSandboxName, prepareEnvironment(allocator, .{
            .io = std.testing.io,
            .base_dir = tmp.dir,
            .command = .{ .agent = "claude", .cli_name = bad },
            .workdir_basename = "proj",
            .store = store.asStore(),
            .backend = fake_backend.asBackend(),
        }));
        try std.testing.expectEqual(@as(usize, 0), store.write_calls);
        try std.testing.expectEqual(@as(usize, 0), fake_backend.list_calls);
    }
}

test "TRM-CLI-001.I6 prepared manager argv passes agent args after -- and omits bare -- when empty" {
    // @test(TRM-CLI-001.I6#da9e4326)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setEnvPaths(&.{"./sbxenv.yaml"});

    var plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{
            .agent = "claude",
            .cli_name = "dev-box",
            .agent_args = &.{ "--resume", "--model", "x" },
        },
        .workdir_basename = "demo",
        .store = store.asStore(),
    });
    defer plan.deinit(allocator);

    const rcmd = RunCommand{ .agent = "claude", .cli_name = "dev-box", .agent_args = &.{ "--resume", "--model", "x" } };
    var argv = try buildAgentArgvList(allocator, plan.managerContext(rcmd, "demo", "bash"));
    defer argv.deinit();
    try std.testing.expectEqualStrings("sbx", argv.slice()[0]);
    try std.testing.expectEqualStrings("env", argv.slice()[1]);
    try std.testing.expectEqualStrings("run", argv.slice()[2]);
    try std.testing.expectEqual(@as(usize, 1), countToken(argv.slice(), "--"));
    try std.testing.expectEqualStrings("--", argv.slice()[argv.slice().len - 4]);
    try std.testing.expectEqualStrings("--resume", argv.slice()[argv.slice().len - 3]);
    try std.testing.expectEqualStrings("--model", argv.slice()[argv.slice().len - 2]);
    try std.testing.expectEqualStrings("x", argv.slice()[argv.slice().len - 1]);

    var empty_plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{ .agent = "claude", .cli_name = "dev-box", .agent_args = &.{} },
        .workdir_basename = "demo",
        .store = store.asStore(),
    });
    defer empty_plan.deinit(allocator);
    const empty_cmd = RunCommand{ .agent = "claude", .cli_name = "dev-box", .agent_args = &.{} };
    var empty_argv = try buildAgentArgvList(allocator, empty_plan.managerContext(empty_cmd, "demo", "bash"));
    defer empty_argv.deinit();
    try std.testing.expectEqual(@as(usize, 0), countToken(empty_argv.slice(), "--"));
}

test "TRM-CLI-001.S2 opencode --name dev-box . /data:ro -- --model sonnet persists mapping and launches" {
    // @integration(TRM-CLI-001.S2#64d3b426)
    // @test(TRM-CLI-001.I4#aead4a1d)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "data");
    try tmp.dir.createDirPath(std.testing.io, "work");
    var proj_dir = try tmp.dir.openDir(std.testing.io, "work", .{});
    defer proj_dir.close(std.testing.io);

    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const data_real = try std.fmt.allocPrint(allocator, "{s}/data", .{root_buf[0..root_n]});
    defer allocator.free(data_real);

    var trace = TestTrace{};
    var store = FakeEnvStore{ .local_exists = true, .trace = &trace };
    store.setAgent("opencode");
    store.setEnvPaths(&.{"./sbxenv.yaml"});

    var fake_backend = FakeListBackend{ .ls_json = "[]", .trace = &trace };

    const data_ro_arg = try std.fmt.allocPrint(allocator, "{s}:ro", .{data_real});
    defer allocator.free(data_ro_arg);

    const cli_folders = [_][]const u8{ ".", data_ro_arg };
    const agent_args = [_][]const u8{ "--model", "sonnet" };
    var plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = proj_dir,
        .command = .{
            .agent = "opencode",
            .cli_name = "dev-box",
            .folders = &cli_folders,
            .agent_args = &agent_args,
        },
        .workdir_basename = "work",
        .store = store.asStore(),
        .backend = fake_backend.asBackend(),
    });
    defer plan.deinit(allocator);

    // Persisted model has mapping path=<realpath data>, readOnly=true, and no ".".
    try std.testing.expect(store.local_exists);
    try std.testing.expectEqual(@as(usize, 1), store.stored_mounts_len);
    try std.testing.expectEqualStrings(data_real, store.stored_mounts[0].path.slice());
    try std.testing.expect(store.stored_mounts[0].read_only);
    try std.testing.expect(!store.stored_mounts[0].has_target);
    try std.testing.expectEqual(@as(usize, 1), store.write_calls);
    try std.testing.expectEqual(@as(usize, 1), fake_backend.list_calls);
    try std.testing.expectEqual(@as(usize, 0), fake_backend.unexpected_calls);

    const list_idx = trace.firstIndex(.list_sandboxes).?;
    const write_idx = trace.firstIndex(.store_write).?;
    try std.testing.expect(list_idx < write_idx);

    const rcmd = RunCommand{ .agent = "opencode", .cli_name = "dev-box", .agent_args = &agent_args };
    var argv = try buildAgentArgvList(allocator, plan.managerContext(rcmd, "work", "bash"));
    defer argv.deinit();
    const expected_argv = [_][]const u8{
        "sbx", "env", "run", "--name", "dev-box", "./sbxenv.yaml", "--", "--model", "sonnet",
    };
    try expectArgvEquals(argv.slice(), &expected_argv);
}

test "TRM-CLI-001.I4 already-declared folders skip sbx ls and writes; shorthand-equivalent match" {
    // @test(TRM-CLI-001.I4#aead4a1d)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "data");

    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const data_real = try std.fmt.allocPrint(allocator, "{s}/data", .{root_buf[0..root_n]});
    defer allocator.free(data_real);

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setEnvPaths(&.{"./sbxenv.yaml"});
    // Stored shorthand expanded by store into a non-readOnly mount.
    try store.addStoredMount(.{ .path = data_real, .target = null, .read_only = false });

    var fake_backend = FakeListBackend{ .ls_json = "[]" };
    var plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{ .agent = "claude", .folders = &.{data_real} },
        .workdir_basename = "proj",
        .store = store.asStore(),
        .backend = fake_backend.asBackend(),
    });
    defer plan.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 0), store.write_calls);
    try std.testing.expectEqual(@as(usize, 0), fake_backend.list_calls);
    try std.testing.expectEqual(@as(usize, 1), store.stored_mounts_len);

    // Ensures local sbxenv.yaml exists when missing and no extra folders requested.
    var fresh_store = FakeEnvStore{ .local_exists = false, .write_sets_name = false };
    var fresh_plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{ .agent = "claude" },
        .workdir_basename = "proj",
        .store = fresh_store.asStore(),
        .backend = fake_backend.asBackend(),
    });
    defer fresh_plan.deinit(allocator);
    try std.testing.expect(fresh_store.local_exists);
    try std.testing.expectEqual(@as(usize, 1), fresh_store.write_calls);
    try std.testing.expectEqualStrings("./sbxenv.yaml", fresh_plan.snapshot.env_paths[0]);
}

test "TRM-CLI-001.I4 present sandbox with differing folders refuses and writes nothing" {
    // @test(TRM-CLI-001.I4#aead4a1d)
    // @test(TRM-CLI-001.E3#933c7621)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "extra1");
    try tmp.dir.createDirPath(std.testing.io, "extra2");

    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const ex1 = try std.fmt.allocPrint(allocator, "{s}/extra1", .{root_buf[0..root_n]});
    defer allocator.free(ex1);
    const ex2 = try std.fmt.allocPrint(allocator, "{s}/extra2", .{root_buf[0..root_n]});
    defer allocator.free(ex2);

    for ([_][]const u8{ "running", "stopped" }) |status| {
        var store = FakeEnvStore{ .local_exists = true };
        store.setAgent("claude");
        store.setEnvPaths(&.{"./sbxenv.yaml"});

        const json = try std.fmt.allocPrint(
            allocator,
            "[{{\"name\":\"other-sbx\",\"agent\":\"claude\",\"status\":\"running\",\"workspaces\":null,\"ports\":null}}," ++
                "{{\"name\":\"my-box\",\"agent\":\"claude\",\"status\":\"{s}\",\"workspaces\":[\"{s}\"],\"ports\":null}}]",
            .{ status, ex1 },
        );
        defer allocator.free(json);
        var fake_backend = FakeListBackend{ .ls_json = json };

        var stderr_mut = try PipePair.init();
        defer stderr_mut.deinit();

        try std.testing.expectError(error.PresentSandboxFolderMismatch, prepareEnvironment(allocator, .{
            .io = std.testing.io,
            .base_dir = tmp.dir,
            .command = .{ .agent = "claude", .cli_name = "my-box", .folders = &.{ ex1, ex2 } },
            .workdir_basename = "proj",
            .store = store.asStore(),
            .backend = fake_backend.asBackend(),
            .stderr_fd = stderr_mut.fds[1],
        }));

        var sbuf: [2048]u8 = undefined;
        const stderr_bytes = try stderr_mut.readAll(&sbuf);
        try std.testing.expect(std.mem.indexOf(u8, stderr_bytes, "Folders") != null);
        try std.testing.expect(std.mem.indexOf(u8, stderr_bytes, "dialog") != null);
        try std.testing.expectEqual(@as(usize, 1), fake_backend.list_calls);
        try std.testing.expectEqual(@as(usize, 0), store.write_calls);
        try std.testing.expectEqual(@as(usize, 0), store.stored_mounts_len);
    }

    // Non-matching sandbox names in sbx ls mean our sandbox is ABSENT -> merge succeeds.
    var store2 = FakeEnvStore{ .local_exists = true };
    store2.setAgent("claude");
    store2.setEnvPaths(&.{"./sbxenv.yaml"});
    var backend2 = FakeListBackend{
        .ls_json = "[{\"name\":\"different-box\",\"agent\":\"claude\",\"status\":\"running\",\"workspaces\":null,\"ports\":null}]",
    };
    var plan2 = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{ .agent = "claude", .cli_name = "my-box", .folders = &.{ex1} },
        .workdir_basename = "proj",
        .store = store2.asStore(),
        .backend = backend2.asBackend(),
    });
    defer plan2.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), store2.write_calls);
    try std.testing.expectEqual(@as(usize, 1), store2.stored_mounts_len);
}

test "TRM-CLI-001.I4 sandboxd unreachable via sbx ls aborts without writes" {
    // @test(TRM-CLI-001.I4#aead4a1d)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "extra");

    const kinds = [_]sandbox.backend.ErrorKind{
        .missing_executable, .spawn_failed, .non_zero_exit, .io_failed,
    };
    for (kinds) |kind| {
        var store = FakeEnvStore{ .local_exists = true };
        store.setEnvPaths(&.{"./sbxenv.yaml"});
        var fake_backend = FakeListBackend{
            .list_error_kind = kind,
            .ls_stderr_text = "sandboxd unreachable",
        };
        var stderr_pipe = try PipePair.init();
        defer stderr_pipe.deinit();

        try std.testing.expectError(error.SandboxCheckFailed, prepareEnvironment(allocator, .{
            .io = std.testing.io,
            .base_dir = tmp.dir,
            .command = .{ .agent = "claude", .folders = &.{"./extra"} },
            .workdir_basename = "proj",
            .store = store.asStore(),
            .backend = fake_backend.asBackend(),
            .stderr_fd = stderr_pipe.fds[1],
        }));
        try std.testing.expectEqual(@as(usize, 0), store.write_calls);
        try std.testing.expectEqual(@as(usize, 1), fake_backend.list_calls);
        var buf: [2048]u8 = undefined;
        const err_bytes = try stderr_pipe.readAll(&buf);
        try std.testing.expect(std.mem.indexOf(u8, err_bytes, "sandboxd unreachable") != null);
    }
}

test "TRM-CLI-001.I7 CLI agent differing from sbxenv uses overlay without refusing" {
    // @test(TRM-CLI-001.I7#202fadd4)
    // @integration(TRM-CLI-001.S3#8e558ee6)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "tmp_overlays");
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const overlay_dir = try std.fmt.allocPrint(allocator, "{s}/tmp_overlays", .{root_buf[0..root_n]});
    defer allocator.free(overlay_dir);

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setEnvPaths(&.{"./sbxenv.yaml"});
    var fake_backend = FakeListBackend{};

    var plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{ .agent = "opencode" },
        .workdir_basename = "proj",
        .store = store.asStore(),
        .backend = fake_backend.asBackend(),
        .temp_dir = overlay_dir,
    });
    defer plan.deinit(allocator);
    try std.testing.expectEqualStrings("opencode", plan.resolved_agent);
    try std.testing.expect(plan.overlay_path != null);
    try std.testing.expectEqual(@as(usize, 2), plan.snapshot.env_paths.len);
    try std.testing.expectEqual(@as(usize, 0), store.write_calls);
    try std.testing.expectEqual(@as(usize, 0), fake_backend.list_calls);

    // Same agent in merged config launches normally without overlay (non-degenerate control).
    var ok_store = FakeEnvStore{ .local_exists = true };
    ok_store.setAgent("opencode");
    ok_store.setEnvPaths(&.{"./sbxenv.yaml"});
    var ok_plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{ .agent = "opencode" },
        .workdir_basename = "proj",
        .store = ok_store.asStore(),
        .backend = fake_backend.asBackend(),
    });
    defer ok_plan.deinit(allocator);
    try std.testing.expect(ok_plan.overlay_path == null);
    try std.testing.expectEqual(@as(usize, 1), ok_plan.snapshot.env_paths.len);
}

test "TRM-CLI-001.E4 invalid folder syntax, SEC-INP-001 failures, and missing paths exit non-zero untouched" {
    // @test(TRM-CLI-001.E4#0cd5fed0)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "colon:dir");

    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const colon_dir_abs = try std.fmt.allocPrint(allocator, "{s}/colon:dir", .{root_buf[0..root_n]});
    defer allocator.free(colon_dir_abs);
    const sentinel = "schemaVersion: \"1\"\nagent: claude\nworkspace: .\n";
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = sentinel });
    const sbxenv_abs = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{root_buf[0..root_n]});
    defer allocator.free(sbxenv_abs);

    const bad_folders = [_][]const u8{
        "a:b:c:d",
        "/tmp:/mnt:rw",
        "",
        ":ro",
        "bad\x1bpath",
        "/tmp:relative",
        "/tmp:/a/../b",
        "/nonexistent-perithek-e4-13579",
        colon_dir_abs,
    };
    for (bad_folders) |bad| {
        var st = FakeEnvStore{ .local_exists = true };
        st.setAgent("claude");
        st.setEnvPaths(&.{sbxenv_abs});
        var fake_backend = FakeListBackend{ .ls_json = "[]" };
        var host_pty = try HostPty.open();
        defer host_pty.deinit();
        var err_pipe = try PipePair.init();
        defer err_pipe.deinit();

        const argv = [_][]const u8{ "perithek", "run", "--agent", "claude", bad };
        const code = runCli(allocator, .{
            .io = std.testing.io,
            .streams = .{ .stdin_fd = host_pty.slave, .stdout_fd = host_pty.slave, .stderr_fd = err_pipe.fds[1] },
            .base_dir = tmp.dir,
            .local_path = sbxenv_abs,
            .env_store = st.asStore(),
            .backend = fake_backend.asBackend(),
        }, &argv);

        try std.testing.expectEqual(@as(u8, 1), code);
        var master_buf: [4096]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 0), host_pty.readMaster(&master_buf));
        var err_buf: [4096]u8 = undefined;
        const err_bytes = try err_pipe.readAll(&err_buf);
        try std.testing.expect(err_bytes.len > 0);
        try std.testing.expectEqual(@as(usize, 0), st.write_calls);
        try std.testing.expectEqual(@as(usize, 0), fake_backend.list_calls);
        try std.testing.expectEqual(@as(usize, 0), fake_backend.unexpected_calls);

        const on_disk = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(65536));
        defer allocator.free(on_disk);
        try std.testing.expectEqualStrings(sentinel, on_disk);
    }
}

test "TRM-CLI-001.E4 bare agent identifier as folder prints helpful -a hint" {
    // @test(TRM-CLI-001.E4#0cd5fed0)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: \"1\"\nagent: claude\nworkspace: .\n" });
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const sbxenv_abs = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{root_buf[0..root_n]});
    defer allocator.free(sbxenv_abs);

    for ([_][]const u8{ "claude", "opencode" }) |agent_name| {
        var st = FakeEnvStore{ .local_exists = true };
        st.setAgent("claude");
        st.setEnvPaths(&.{sbxenv_abs});
        var fake_backend = FakeListBackend{ .ls_json = "[]" };
        var host_pty = try HostPty.open();
        defer host_pty.deinit();
        var err_pipe = try PipePair.init();
        defer err_pipe.deinit();
        const argv = [_][]const u8{ "perithek", "run", "--agent", "claude", agent_name };
        const code = runCli(allocator, .{
            .io = std.testing.io,
            .streams = .{ .stdin_fd = host_pty.slave, .stdout_fd = host_pty.slave, .stderr_fd = err_pipe.fds[1] },
            .base_dir = tmp.dir,
            .local_path = sbxenv_abs,
            .env_store = st.asStore(),
            .backend = fake_backend.asBackend(),
        }, &argv);
        try std.testing.expectEqual(@as(u8, 1), code);
        var err_buf: [4096]u8 = undefined;
        const err_bytes = try err_pipe.readAll(&err_buf);
        const expected = try std.fmt.allocPrint(
            allocator,
            "perithek: folder \"{s}\" not found (to select an agent, use: perithek run -a {s})",
            .{ agent_name, agent_name },
        );
        defer allocator.free(expected);
        try std.testing.expect(std.mem.indexOf(u8, err_bytes, expected) != null);
        try std.testing.expectEqual(@as(usize, 0), st.write_calls);
        try std.testing.expectEqual(@as(usize, 0), fake_backend.list_calls);
    }
}

test "TRM-CLI-001.I3 launches only sbx env run without guest installs or tmux" {
    // @test(TRM-CLI-001.I3#31d38aa2)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setEnvPaths(&.{"./sbxenv.yaml"});

    var plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{ .agent = "claude" },
        .workdir_basename = "demo",
        .store = store.asStore(),
    });
    defer plan.deinit(allocator);
    const rcmd = RunCommand{ .agent = "claude" };
    var argv = try manager.buildAgentArgv(allocator, plan.managerContext(rcmd, "demo", "bash"));
    defer argv.deinit();
    try std.testing.expectEqualStrings("sbx", argv.slice()[0]);
    try std.testing.expectEqualStrings("env", argv.slice()[1]);
    try std.testing.expectEqualStrings("run", argv.slice()[2]);
    try std.testing.expectEqual(@as(usize, 0), countToken(argv.slice(), "tmux"));

    // Full runCli launch never invokes backend exec/run/remove mutation methods.
    var fake_backend = FakeListBackend{};
    var host_pty = try HostPty.open();
    defer host_pty.deinit();
    var spawner = TestSpawner{ .mode = .printf };
    var err_pipe = try PipePair.init();
    defer err_pipe.deinit();
    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host_pty.slave, .stdout_fd = host_pty.slave, .stderr_fd = err_pipe.fds[1] },
        .base_dir = tmp.dir,
        .env_store = store.asStore(),
        .backend = fake_backend.asBackend(),
        .spawner = spawner.spawner(),
        .loop_budget = 2000,
    }, &.{ "perithek", "run", "--agent", "claude" });
    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqual(@as(usize, 0), fake_backend.unexpected_calls);
    try std.testing.expectEqual(@as(usize, 0), fake_backend.list_calls);
    try std.testing.expectEqual(@as(usize, 1), spawner.spawn_count);
    for (spawner.argv[0..spawner.argc]) |arg| {
        try std.testing.expect(!std.mem.eql(u8, arg.slice(), "tmux"));
    }
}

test "TRM-CLI-001 defaultEnvStore resolves existing local sbxenv.yaml and leaves YAML merge to S-04 seam" {
    // @test(TRM-CLI-001.I4#aead4a1d)
    // @test(TRM-CLI-001.S1#38793af6)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "name: demo\nagent: claude\n" });

    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const abs_yaml = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{root_buf[0..root_n]});
    defer allocator.free(abs_yaml);

    const store = defaultEnvStore();
    var snap = try store.readMerged(std.testing.io, allocator, abs_yaml, null);
    defer snap.deinit(allocator);
    try std.testing.expect(snap.local_exists);
    try std.testing.expectEqual(@as(usize, 1), snap.env_paths.len);
    try std.testing.expectEqualStrings(abs_yaml, snap.env_paths[0]);

    var missing_snap = try store.readMerged(std.testing.io, allocator, "/nonexistent-sbxenv-987/sbxenv.yaml", null);
    defer missing_snap.deinit(allocator);
    try std.testing.expect(!missing_snap.local_exists);
    try std.testing.expectEqual(@as(usize, 0), missing_snap.env_paths.len);
    try std.testing.expectError(error.Unsupported, store.writeLocal(std.testing.io, allocator, .{
        .local_path = abs_yaml,
        .agent = "claude",
        .derived_name = "claude-proj",
        .additional_workspaces = &.{.{ .path = "/tmp" }},
    }));

    var plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .local_path = abs_yaml,
        .command = .{ .agent = "claude" },
        .workdir_basename = "work",
        .store = store,
    });
    defer plan.deinit(allocator);
    try std.testing.expectEqualStrings(abs_yaml, plan.snapshot.env_paths[0]);

    // Without local sbxenv.yaml and without a YAML writer plugged in, aborts cleanly without writing YAML.
    var empty_tmp = std.testing.tmpDir(.{});
    defer empty_tmp.cleanup();
    var empty_root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const empty_root_n = try empty_tmp.dir.realPath(std.testing.io, &empty_root_buf);
    const missing_yaml = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{empty_root_buf[0..empty_root_n]});
    defer allocator.free(missing_yaml);
    try std.testing.expectError(error.StoreWriteFailed, prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = empty_tmp.dir,
        .local_path = missing_yaml,
        .command = .{ .agent = "claude" },
        .workdir_basename = "work",
        .store = store,
    }));
    try std.testing.expectError(error.FileNotFound, empty_tmp.dir.access(std.testing.io, "sbxenv.yaml", .{}));
}

test "TRM-CLI-001.I4 property: folder dedupe, canonical primary filter, and argv name/-- shape" {
    // @test(TRM-CLI-001.I4#aead4a1d)
    // @test(TRM-CLI-001.I5#83ec6157)
    // @test(TRM-CLI-001.I6#da9e4326)
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "work");
    try tmp.dir.createDirPath(std.testing.io, "extraA");
    try tmp.dir.createDirPath(std.testing.io, "extraB");
    var work_dir = try tmp.dir.openDir(std.testing.io, "work", .{});
    defer work_dir.close(std.testing.io);

    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const alloc = std.testing.allocator;
    const cwd_real = try std.fmt.allocPrint(alloc, "{s}/work", .{root_buf[0..root_n]});
    defer alloc.free(cwd_real);
    const ex_a = try std.fmt.allocPrint(alloc, "{s}/extraA", .{root_buf[0..root_n]});
    defer alloc.free(ex_a);
    const ex_b = try std.fmt.allocPrint(alloc, "{s}/extraB", .{root_buf[0..root_n]});
    defer alloc.free(ex_b);

    var path_a_ro_buf: [600]u8 = undefined;
    const paro = try std.fmt.bufPrint(&path_a_ro_buf, "{s}:ro", .{ex_a});
    var path_b_target_buf: [600]u8 = undefined;
    const pbt = try std.fmt.bufPrint(&path_b_target_buf, "{s}:/target/b", .{ex_b});

    var prng = std.Random.DefaultPrng.init(0x51CE_2026_ABCD_1234);
    const rng = prng.random();

    for (0..400) |_| {
        const a_ro = rng.uintLessThan(u8, 2) == 1;
        const include_b = rng.uintLessThan(u8, 2) == 1;
        const include_plain_a = rng.uintLessThan(u8, 2) == 1;
        const use_cli_name = rng.uintLessThan(u8, 2) == 1;
        const use_yaml_name = rng.uintLessThan(u8, 2) == 1;
        const yaml_name: ?[]const u8 = if (use_yaml_name) "yaml-name" else null;
        const cli_name: ?[]const u8 = if (use_cli_name) "cli-name" else null;

        var folder_buf: [6][]const u8 = undefined;
        var f_len: usize = 0;
        folder_buf[f_len] = ".";
        f_len += 1;
        folder_buf[f_len] = cwd_real;
        f_len += 1;
        folder_buf[f_len] = if (a_ro) paro else ex_a;
        f_len += 1;
        if (include_b) {
            folder_buf[f_len] = pbt;
            f_len += 1;
        }
        if (include_plain_a) {
            folder_buf[f_len] = ex_a;
            f_len += 1;
        }

        var store = FakeEnvStore{ .local_exists = true };
        store.setAgent("claude");
        store.setName(yaml_name);
        store.setEnvPaths(&.{"./sbxenv.yaml"});
        var fake_backend = FakeListBackend{ .ls_json = "[]" };

        const agent_args: []const []const u8 = switch (rng.uintLessThan(u8, 3)) {
            0 => &.{},
            1 => &.{"--resume"},
            else => &.{ "--model", "opus-4.6" },
        };

        var plan = try prepareEnvironment(alloc, .{
            .io = std.testing.io,
            .base_dir = work_dir,
            .command = .{
                .agent = "claude",
                .cli_name = cli_name,
                .folders = folder_buf[0..f_len],
                .agent_args = agent_args,
            },
            .workdir_basename = "work",
            .store = store.asStore(),
            .backend = fake_backend.asBackend(),
        });
        defer plan.deinit(alloc);

        for (plan.snapshot.additional_workspaces) |m| {
            try std.testing.expect(!std.mem.eql(u8, m.path, cwd_real));
            try std.testing.expect(!std.mem.eql(u8, m.path, "."));
        }

        // Compute expected deduplicated extra set independently from folder_buf inputs.
        var expected_mounts: [3]WorkspaceMount = undefined;
        var expected_count: usize = 0;
        for (folder_buf[0..f_len]) |raw_f| {
            if (std.mem.eql(u8, raw_f, ".") or std.mem.eql(u8, raw_f, cwd_real)) continue;
            const spec = try parseFolderSpec(raw_f);
            // Only extra_a/extra_b real paths remain.
            var candidate = WorkspaceMount{ .path = ex_a, .target = spec.target, .read_only = spec.read_only };
            if (std.mem.eql(u8, spec.host, ex_b)) candidate.path = ex_b;
            var dup = false;
            for (expected_mounts[0..expected_count]) |existing| {
                if (sameMount(existing, candidate)) dup = true;
            }
            if (!dup) {
                expected_mounts[expected_count] = candidate;
                expected_count += 1;
            }
        }
        try std.testing.expectEqual(expected_count, store.stored_mounts_len);
        for (expected_mounts[0..expected_count]) |want| {
            var found = false;
            for (store.stored_mounts[0..store.stored_mounts_len]) |got| {
                if (sameMount(got.toMount(), want)) found = true;
            }
            try std.testing.expect(found);
        }

        const mctx = plan.managerContext(.{
            .agent = "claude",
            .cli_name = cli_name,
            .agent_args = agent_args,
        }, "work", "bash");
        var argv = try manager.buildAgentArgv(alloc, mctx);
        defer argv.deinit();
        const slice = argv.slice();
        const has_name_flag = cli_name != null or yaml_name == null;
        try std.testing.expectEqual(@as(usize, if (has_name_flag) 1 else 0), countToken(slice, "--name"));
        if (agent_args.len > 0) {
            try std.testing.expectEqual(@as(usize, 1), countToken(slice, "--"));
            try expectArgvEquals(slice[slice.len - agent_args.len ..], agent_args);
            try std.testing.expectEqualStrings("--", slice[slice.len - agent_args.len - 1]);
        } else {
            try std.testing.expectEqual(@as(usize, 0), countToken(slice, "--"));
        }
    }
}

// ---------------------------------------------------------------------------
// Terminal session, termios, alternate screen, and signal guard tests
// ---------------------------------------------------------------------------

test "TRM-CLI-001.I2 rawTermios disables canonical/echo/ISIG/OPOST and sets CS8 VMIN/VTIME" {
    // @test(TRM-CLI-001.I2#a1fe7bf3)
    var host = try HostPty.open();
    defer host.deinit();
    const original = try host.termiosNow();

    const raw = rawTermios(original);
    try std.testing.expect(!raw.lflag.ECHO);
    try std.testing.expect(!raw.lflag.ECHONL);
    try std.testing.expect(!raw.lflag.ICANON);
    try std.testing.expect(!raw.lflag.ISIG);
    try std.testing.expect(!raw.lflag.IEXTEN);
    try std.testing.expect(!raw.oflag.OPOST);
    try std.testing.expect(!raw.iflag.ICRNL);
    try std.testing.expect(!raw.iflag.IXON);
    try std.testing.expect(!raw.iflag.IGNBRK);
    try std.testing.expect(!raw.iflag.BRKINT);
    try std.testing.expect(!raw.iflag.PARMRK);
    try std.testing.expect(!raw.iflag.ISTRIP);
    try std.testing.expect(!raw.iflag.INLCR);
    try std.testing.expect(!raw.iflag.IGNCR);
    try std.testing.expect(!raw.cflag.PARENB);
    try std.testing.expect(raw.cflag.CSIZE == .CS8);
    try std.testing.expect(raw.cflag.CREAD);

    const vmin_idx: usize = @backingInt(std.posix.V.MIN);
    const vtime_idx: usize = @backingInt(std.posix.V.TIME);
    try std.testing.expectEqual(@as(std.c.cc_t, 1), raw.cc[vmin_idx]);
    try std.testing.expectEqual(@as(std.c.cc_t, 0), raw.cc[vtime_idx]);

    // Input termios value is unchanged (pure value function).
    try expectSameTermios(original, try host.termiosNow());
}

test "TRM-CLI-001.I2 TerminalSession enters alternate screen on PTY and restores mode and title once" {
    // @test(TRM-CLI-001.I2#a1fe7bf3)
    var host = try HostPty.open();
    defer host.deinit();
    const before = try host.termiosNow();

    var session = TerminalSession.init(.{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = 2 });
    try session.enter(std.testing.allocator, "perithek · claude\x1b]2;evil\x07");

    // During session, slave is in raw mode (ECHO/ICANON/OPOST disabled).
    const during = try host.termiosNow();
    try std.testing.expect(!during.lflag.ECHO);
    try std.testing.expect(!during.lflag.ICANON);
    try std.testing.expect(!during.oflag.OPOST);
    try std.testing.expect(session.active);

    session.restoreAll();
    // Repeated restore calls are idempotent (manager hooks + defer both safe).
    session.restoreTerminal();
    session.restoreTitle();
    session.restoreAll();
    session.deinit();

    const after = try host.termiosNow();
    try expectSameTermios(before, after);

    var captured: [16384]u8 = undefined;
    const n = host.readMaster(&captured);
    const bytes = captured[0..n];
    try std.testing.expect(std.mem.startsWith(u8, bytes, TerminalSession.enter_sequence));
    try std.testing.expect(std.mem.indexOf(u8, bytes, "\x1b]2;perithek · claude") != null);
    // Malicious OSC payload inside title is stripped completely (SEC-DSP-001) and never breaks out.
    try std.testing.expect(std.mem.indexOf(u8, bytes, "evil") == null);
    const title_end = std.mem.indexOf(u8, bytes, "\x1b]2;perithek · claude\x07") orelse return error.TestUnexpectedResult;
    const title_end_end = title_end + "\x1b]2;perithek · claude\x07".len;
    const clear_pos = std.mem.lastIndexOf(u8, bytes, TerminalSession.title_clear_sequence).?;
    try std.testing.expect(clear_pos > title_end_end);

    // Restoration sequence emitted exactly once and followed by title clear.
    const exit_seq = TerminalSession.exit_sequence;
    try std.testing.expect(std.mem.endsWith(u8, bytes, exit_seq ++ TerminalSession.title_clear_sequence));
    const first_exit = std.mem.indexOf(u8, bytes, exit_seq).?;
    try std.testing.expect(std.mem.lastIndexOf(u8, bytes, exit_seq).? == first_exit);
    try std.testing.expect(first_exit > std.mem.indexOf(u8, bytes, TerminalSession.enter_sequence).?);
}

test "TRM-RND-001.I4 TerminalSession enables SGR mouse mode on entry and disables it on teardown" {
    // @test(TRM-RND-001.I4#d56173be)
    // @test(TUI-SEL-001.I6#1133e632)
    try std.testing.expect(std.mem.indexOf(u8, TerminalSession.enter_sequence, "\x1b[?1000h\x1b[?1006h\x1b[?1002h\x1b[?1003h") != null);
    try std.testing.expect(std.mem.indexOf(u8, TerminalSession.exit_sequence, "\x1b[?1006l\x1b[?1000l\x1b[?1002l\x1b[?1003l") != null);

    var host = try HostPty.open();
    defer host.deinit();
    var session = TerminalSession.init(.{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = 2 });
    try session.enter(std.testing.allocator, "perithek");
    session.deinit();
    var captured: [16384]u8 = undefined;
    const n = host.readMaster(&captured);
    const bytes = captured[0..n];
    const enable_pos = std.mem.indexOf(u8, bytes, "\x1b[?1000h\x1b[?1006h") orelse return error.TestUnexpectedResult;
    const disable_pos = std.mem.indexOf(u8, bytes, "\x1b[?1006l\x1b[?1000l") orelse return error.TestUnexpectedResult;
    try std.testing.expect(disable_pos > enable_pos);
}

test "TRM-CLI-001.E1 TerminalSession refuses non-TTY stdin or stdout with zero escape writes" {
    // @test(TRM-CLI-001.E1#ec1c2f04)
    const allocator = std.testing.allocator;

    // stdin non-TTY, stdout TTY.
    {
        var in_pipe = try PipePair.init();
        defer in_pipe.deinit();
        var host = try HostPty.open();
        defer host.deinit();
        var session = TerminalSession.init(.{ .stdin_fd = in_pipe.fds[0], .stdout_fd = host.slave });
        try std.testing.expectError(error.NotATty, session.enter(allocator, "perithek"));
        var buf: [1024]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 0), host.readMaster(&buf));
    }

    // stdin TTY, stdout non-TTY.
    {
        var host = try HostPty.open();
        defer host.deinit();
        var out_pipe = try PipePair.init();
        defer out_pipe.deinit();
        var session = TerminalSession.init(.{ .stdin_fd = host.slave, .stdout_fd = out_pipe.fds[1] });
        try std.testing.expectError(error.NotATty, session.enter(allocator, "perithek"));
        var buf: [1024]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 0), (try out_pipe.readAll(&buf)).len);
        try expectSameTermios(try host.termiosNow(), try host.termiosNow());
    }
}

test "TRM-CLI-001.I2 SignalGuard catches SIGINT SIGTERM SIGHUP via self-pipe and restores prior handlers" {
    // @test(TRM-CLI-001.I2#a1fe7bf3)
    const signals = [_]std.posix.SIG{ .INT, .TERM, .HUP };
    var before: [3]std.posix.Sigaction = undefined;
    for (signals, 0..) |sig, i| {
        try std.testing.expectEqual(@as(c_int, 0), std.c.sigaction(sig, null, &before[i]));
    }

    var guard = try SignalGuard.init();
    defer guard.deinit();
    const saved_read_fd = guard.readFd();

    var installed: [3]std.posix.Sigaction = undefined;
    for (signals, 0..) |sig, i| {
        try std.testing.expectEqual(@as(c_int, 0), std.c.sigaction(sig, null, &installed[i]));
        try std.testing.expect(installed[i].handler.handler != null);
        try std.testing.expect(installed[i].handler.handler != before[i].handler.handler);
    }

    const expected_codes = [_]u8{ 130, 143, 129 };
    for (signals, 0..) |sig, i| {
        try std.testing.expectEqual(@as(c_int, 0), std.c.kill(std.c.getpid(), sig));
        var received: ?std.posix.SIG = null;
        var attempts: usize = 0;
        while (attempts < 100 and received == null) : (attempts += 1) {
            var fds = [_]std.posix.pollfd{.{ .fd = guard.readFd(), .events = std.posix.POLL.IN, .revents = 0 }};
            _ = std.posix.poll(&fds, 100) catch 0;
            received = guard.pendingSignal();
        }
        try std.testing.expectEqual(sig, received.?);
        const number: u32 = @backingInt(received.?);
        try std.testing.expectEqual(expected_codes[i], @as(u8, @intCast(128 + number)));
    }

    // SIGWINCH wakes poll without producing a fatal pending signal.
    try std.testing.expectEqual(@as(c_int, 0), std.c.kill(std.c.getpid(), .WINCH));
    var fds = [_]std.posix.pollfd{.{ .fd = guard.readFd(), .events = std.posix.POLL.IN, .revents = 0 }};
    _ = std.posix.poll(&fds, 200) catch 0;
    try std.testing.expect(guard.pendingSignal() == null);
    try std.testing.expect(guard.takeResizePending());
    try std.testing.expect(!guard.takeResizePending());

    guard.deinit();
    guard.deinit();

    // Prior dispositions restored and self-pipe fds closed (EBADF on fcntl).
    for (signals, 0..) |sig, i| {
        var after: std.posix.Sigaction = undefined;
        try std.testing.expectEqual(@as(c_int, 0), std.c.sigaction(sig, null, &after));
        try std.testing.expect(after.handler.handler == before[i].handler.handler);
    }
    try std.testing.expect(std.c.fcntl(saved_read_fd, std.c.F.GETFL) == -1);
}

// ---------------------------------------------------------------------------
// Full runCli integration tests: S1, I2, E1, I5, I6, CFG-HST-001.I7, TRM-CLI-002
// ---------------------------------------------------------------------------
