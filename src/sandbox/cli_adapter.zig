const std = @import("std");
const security = @import("security");
const secret_buf = security.secret_buf;
const backend = @import("backend.zig");
const parsers = @import("json_parsers.zig");
const naming = @import("naming.zig");

const Allocator = std.mem.Allocator;

const max_captured_output: usize = 4 * 1024 * 1024;
const max_event_stderr: usize = 65536;
const max_event_line_bytes: usize = 64 * 1024;

pub const SpawnFailure = enum {
    missing_executable,
    spawn_failed,
    secret_submission_failed,
};

/// Outcome of one direct argv invocation before error mapping.
pub const RawResult = struct {
    exit_code: ?u8 = null,
    spawn_failure: ?SpawnFailure = null,
    stdout: ?[]u8 = null,
    stderr: ?[]u8 = null,

    pub fn deinit(self: *RawResult, allocator: Allocator) void {
        if (self.stdout) |bytes| allocator.free(bytes);
        if (self.stderr) |bytes| allocator.free(bytes);
        self.* = .{};
    }
};

pub const RunRequest = struct {
    argv: []const []const u8,
    stdin_secret: ?*secret_buf.DefaultSecretBuffer = null,
    interactive: bool = false,
};

/// Test seam for deterministic argv/stdin/stdout simulation. Production code
/// leaves this null and invokes std.process.Child directly.
pub const Runner = struct {
    ctx: ?*anyopaque,
    runFn: *const fn (ctx: ?*anyopaque, allocator: Allocator, io: std.Io, request: RunRequest) RawResult,
};

pub const Options = struct {
    program: []const u8 = "sbx",
    runner: ?Runner = null,
};

/// Direct-argv CLI implementation of SbxBackend. Every subprocess is spawned
/// with an explicit argv list and zero shell wrappers.
/// @implements(SBX-BCK-001.I3#78dc2c7e)
/// @implements(SBX-BCK-001.I4#87cdf54f)
/// @implements(SBX-BCK-001.I5#773887ed)
/// @implements(SBX-BCK-001.I6#54ebad31)
/// @implements(SBX-BCK-001.I7#b41e6b4b)
/// @implements(SBX-BCK-001.I8#13fa1d7a)
pub const CliSbxBackend = struct {
    io: std.Io,
    options: Options,

    pub fn init(io: std.Io, options: Options) CliSbxBackend {
        return .{ .io = io, .options = options };
    }

    pub fn asBackend(self: *CliSbxBackend) backend.SbxBackend {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn invalidArgument() backend.BackendError {
        return .{ .kind = .invalid_argument };
    }

    fn ioFailed() backend.BackendError {
        return .{ .kind = .io_failed };
    }

    fn mapParseError(err: parsers.ParseError) backend.BackendError {
        return .{ .kind = switch (err) {
            error.MalformedJson => .malformed_json,
            error.MissingField => .missing_field,
            error.InvalidFieldType => .invalid_field_type,
            error.OutOfMemory => .io_failed,
        } };
    }

    fn sanitizeStderr(allocator: Allocator, raw: []const u8) ?[]u8 {
        if (raw.len == 0) return null;
        const cleaned = security.display.sanitizeUiText(allocator, raw) catch return null;
        if (cleaned.len == 0) {
            allocator.free(cleaned);
            return null;
        }
        return cleaned;
    }

    const CommandOutput = struct {
        stdout: ?[]u8 = null,
        stderr: ?[]u8 = null,

        fn deinit(self: *CommandOutput, allocator: Allocator) void {
            if (self.stdout) |bytes| allocator.free(bytes);
            if (self.stderr) |bytes| allocator.free(bytes);
            self.* = .{};
        }

        fn stdoutText(self: *const CommandOutput) []const u8 {
            return self.stdout orelse "";
        }
    };

    const ExecOutcome = union(enum) {
        ok: CommandOutput,
        err: backend.BackendError,
    };

    fn executeRaw(self: *CliSbxBackend, allocator: Allocator, request: RunRequest) ExecOutcome {
        // A secret buffer is always wiped once it enters backend execution.
        defer if (request.stdin_secret) |buffer| buffer.wipe();
        if (request.argv.len == 0) return .{ .err = invalidArgument() };
        security.input.validateDirectArgv(request.argv[0], request.argv[1..]) catch {
            return .{ .err = invalidArgument() };
        };

        var raw = if (self.options.runner) |runner|
            runner.runFn(runner.ctx, allocator, self.io, request)
        else
            spawnRun(allocator, self.io, request);
        defer raw.deinit(allocator);

        if (raw.spawn_failure) |failure| {
            const kind: backend.ErrorKind = switch (failure) {
                .missing_executable => .missing_executable,
                .spawn_failed => .spawn_failed,
                .secret_submission_failed => .secret_submission_failed,
            };
            return .{ .err = .{
                .kind = kind,
                .stderr = if (raw.stderr) |bytes| sanitizeStderr(allocator, bytes) else null,
            } };
        }
        if (raw.exit_code) |code| {
            if (code != 0) {
                return .{ .err = .{
                    .kind = .non_zero_exit,
                    .exit_code = code,
                    .stderr = if (raw.stderr) |bytes| sanitizeStderr(allocator, bytes) else null,
                } };
            }
        } else {
            return .{ .err = .{
                .kind = .non_zero_exit,
                .stderr = if (raw.stderr) |bytes| sanitizeStderr(allocator, bytes) else null,
            } };
        }

        const output = CommandOutput{ .stdout = raw.stdout, .stderr = raw.stderr };
        raw.stdout = null;
        raw.stderr = null;
        return .{ .ok = output };
    }

    fn listSandboxes(ctx: *anyopaque, allocator: Allocator) backend.Outcome([]backend.SandboxInfo) {
        const self: *CliSbxBackend = @ptrCast(@alignCast(ctx));
        const argv = buildLsArgv(allocator, self.options.program) catch return .{ .err = ioFailed() };
        defer allocator.free(argv);
        var output = switch (self.executeRaw(allocator, .{ .argv = argv })) {
            .ok => |value| value,
            .err => |err| return .{ .err = err },
        };
        defer output.deinit(allocator);
        const items = parsers.parseLs(allocator, output.stdoutText()) catch |err| return .{ .err = mapParseError(err) };
        return .{ .ok = items };
    }

    fn loadNetworkLog(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8) backend.Outcome([]backend.NetworkLogEntry) {
        const self: *CliSbxBackend = @ptrCast(@alignCast(ctx));
        naming.validate(sandbox) catch return .{ .err = invalidArgument() };
        const argv = buildPolicyLogArgv(allocator, self.options.program, sandbox) catch return .{ .err = ioFailed() };
        defer allocator.free(argv);
        var output = switch (self.executeRaw(allocator, .{ .argv = argv })) {
            .ok => |value| value,
            .err => |err| return .{ .err = err },
        };
        defer output.deinit(allocator);
        const items = parsers.parsePolicyLog(allocator, output.stdoutText()) catch |err| return .{ .err = mapParseError(err) };
        return .{ .ok = items };
    }

    fn listPolicies(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8) backend.Outcome([]backend.PolicyRule) {
        const self: *CliSbxBackend = @ptrCast(@alignCast(ctx));
        naming.validate(sandbox) catch return .{ .err = invalidArgument() };
        const argv = buildPolicyLsArgv(allocator, self.options.program, sandbox) catch return .{ .err = ioFailed() };
        defer allocator.free(argv);
        var output = switch (self.executeRaw(allocator, .{ .argv = argv })) {
            .ok => |value| value,
            .err => |err| return .{ .err = err },
        };
        defer output.deinit(allocator);
        const items = parsers.parsePolicyLs(allocator, output.stdoutText()) catch |err| return .{ .err = mapParseError(err) };
        return .{ .ok = items };
    }

    fn listApprovals(ctx: *anyopaque, allocator: Allocator) backend.Outcome([]backend.ApprovalRequest) {
        const self: *CliSbxBackend = @ptrCast(@alignCast(ctx));
        const argv = buildApprovalLsArgv(allocator, self.options.program) catch return .{ .err = ioFailed() };
        defer allocator.free(argv);
        var output = switch (self.executeRaw(allocator, .{ .argv = argv })) {
            .ok => |value| value,
            .err => |err| return .{ .err = err },
        };
        defer output.deinit(allocator);
        const items = parsers.parseApprovalLs(allocator, output.stdoutText()) catch |err| return .{ .err = mapParseError(err) };
        return .{ .ok = items };
    }

    fn respondApproval(ctx: *anyopaque, allocator: Allocator, approval_id: []const u8, option_id: []const u8) backend.Outcome(void) {
        const self: *CliSbxBackend = @ptrCast(@alignCast(ctx));
        security.input.validateApprovalId(approval_id) catch return .{ .err = invalidArgument() };
        security.input.validateOptionId(option_id) catch return .{ .err = invalidArgument() };
        const argv = buildApprovalRespondArgv(allocator, self.options.program, approval_id, option_id) catch return .{ .err = ioFailed() };
        defer allocator.free(argv);
        var output = switch (self.executeRaw(allocator, .{ .argv = argv })) {
            .ok => |value| value,
            .err => |err| return .{ .err = err },
        };
        output.deinit(allocator);
        return .{ .ok = {} };
    }

    fn listSecrets(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8) backend.Outcome([]backend.SecretEntry) {
        const self: *CliSbxBackend = @ptrCast(@alignCast(ctx));
        naming.validate(sandbox) catch return .{ .err = invalidArgument() };
        const argv = buildSecretLsArgv(allocator, self.options.program, sandbox) catch return .{ .err = ioFailed() };
        defer allocator.free(argv);
        var output = switch (self.executeRaw(allocator, .{ .argv = argv })) {
            .ok => |value| value,
            .err => |err| return .{ .err = err },
        };
        defer output.deinit(allocator);
        const items = parsers.parseSecretLs(allocator, output.stdoutText()) catch |err| return .{ .err = mapParseError(err) };
        return .{ .ok = items };
    }

    fn setSecret(ctx: *anyopaque, allocator: Allocator, service: []const u8, options: backend.SetSecretOptions, secret: ?*secret_buf.DefaultSecretBuffer) backend.Outcome(void) {
        const self: *CliSbxBackend = @ptrCast(@alignCast(ctx));
        // Never leak a submitted secret on validation or backend failure.
        defer if (secret) |buffer| buffer.wipe();
        security.input.validateServiceName(service) catch return .{ .err = invalidArgument() };
        naming.validate(options.sandbox) catch return .{ .err = invalidArgument() };
        if (options.command) |command| {
            if (command.len == 0 or secret != null or !validSecretCommand(command)) return .{ .err = invalidArgument() };
        } else if (secret == null) {
            return .{ .err = invalidArgument() };
        }
        if (options.refresh) |refresh| {
            if (refresh.len == 0 or options.command == null or !validSecretRefresh(refresh)) return .{ .err = invalidArgument() };
        }
        const argv = buildSecretSetArgv(allocator, self.options.program, service, options) catch return .{ .err = ioFailed() };
        defer allocator.free(argv);
        var output = switch (self.executeRaw(allocator, .{
            .argv = argv,
            .stdin_secret = if (options.command == null) secret else null,
        })) {
            .ok => |value| value,
            .err => |err| return .{ .err = err },
        };
        output.deinit(allocator);
        return .{ .ok = {} };
    }

    fn removeSecret(ctx: *anyopaque, allocator: Allocator, service: []const u8, sandbox: []const u8) backend.Outcome(void) {
        const self: *CliSbxBackend = @ptrCast(@alignCast(ctx));
        security.input.validateServiceName(service) catch return .{ .err = invalidArgument() };
        naming.validate(sandbox) catch return .{ .err = invalidArgument() };
        const argv = buildSecretRmArgv(allocator, self.options.program, service, sandbox) catch return .{ .err = ioFailed() };
        defer allocator.free(argv);
        var output = switch (self.executeRaw(allocator, .{ .argv = argv })) {
            .ok => |value| value,
            .err => |err| return .{ .err = err },
        };
        output.deinit(allocator);
        return .{ .ok = {} };
    }

    fn allowNetwork(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8, host: []const u8) backend.Outcome(void) {
        return policyMutation(ctx, allocator, sandbox, host, .allow);
    }

    fn denyNetwork(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8, host: []const u8) backend.Outcome(void) {
        return policyMutation(ctx, allocator, sandbox, host, .deny);
    }

    const NetworkDecision = enum { allow, deny };

    fn policyMutation(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8, host: []const u8, decision: NetworkDecision) backend.Outcome(void) {
        const self: *CliSbxBackend = @ptrCast(@alignCast(ctx));
        naming.validate(sandbox) catch return .{ .err = invalidArgument() };
        security.input.validateHostname(host) catch return .{ .err = invalidArgument() };
        const argv = switch (decision) {
            .allow => buildPolicyAllowNetworkArgv(allocator, self.options.program, sandbox, host) catch return .{ .err = ioFailed() },
            .deny => buildPolicyDenyNetworkArgv(allocator, self.options.program, sandbox, host) catch return .{ .err = ioFailed() },
        };
        defer allocator.free(argv);
        var output = switch (self.executeRaw(allocator, .{ .argv = argv })) {
            .ok => |value| value,
            .err => |err| return .{ .err = err },
        };
        output.deinit(allocator);
        return .{ .ok = {} };
    }

    fn removeNetworkRule(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8, selector: backend.RemoveRuleSelector) backend.Outcome(void) {
        const self: *CliSbxBackend = @ptrCast(@alignCast(ctx));
        naming.validate(sandbox) catch return .{ .err = invalidArgument() };
        switch (selector) {
            .id => |id| security.input.validatePolicyRuleId(id) catch return .{ .err = invalidArgument() },
            .resource => |resource| security.input.validateHostname(resource) catch return .{ .err = invalidArgument() },
        }
        const argv = buildPolicyRmNetworkArgv(allocator, self.options.program, sandbox, selector) catch return .{ .err = ioFailed() };
        defer allocator.free(argv);
        var output = switch (self.executeRaw(allocator, .{ .argv = argv })) {
            .ok => |value| value,
            .err => |err| return .{ .err = err },
        };
        output.deinit(allocator);
        return .{ .ok = {} };
    }

    fn removeEnvironment(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8) backend.Outcome(void) {
        return removeEnvironmentImpl(ctx, allocator, paths, null);
    }

    fn removeEnvironmentNamed(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8, name: ?[]const u8) backend.Outcome(void) {
        return removeEnvironmentImpl(ctx, allocator, paths, name);
    }

    fn removeEnvironmentImpl(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8, name: ?[]const u8) backend.Outcome(void) {
        const self: *CliSbxBackend = @ptrCast(@alignCast(ctx));
        for (paths) |path| security.input.validateHostPath(path) catch return .{ .err = invalidArgument() };
        if (name) |value| naming.validate(value) catch return .{ .err = invalidArgument() };
        const argv = buildEnvRmNamedArgv(allocator, self.options.program, paths, name) catch return .{ .err = ioFailed() };
        defer allocator.free(argv);
        var output = switch (self.executeRaw(allocator, .{ .argv = argv })) {
            .ok => |value| value,
            .err => |err| return .{ .err = err },
        };
        output.deinit(allocator);
        return .{ .ok = {} };
    }

    fn runEnvironment(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8, args: []const []const u8) backend.Outcome(void) {
        return runEnvironmentImpl(ctx, allocator, paths, args, null);
    }

    fn runEnvironmentNamed(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8, args: []const []const u8, name: ?[]const u8) backend.Outcome(void) {
        return runEnvironmentImpl(ctx, allocator, paths, args, name);
    }

    fn runEnvironmentImpl(
        ctx: *anyopaque,
        allocator: Allocator,
        paths: []const []const u8,
        args: []const []const u8,
        name: ?[]const u8,
    ) backend.Outcome(void) {
        const self: *CliSbxBackend = @ptrCast(@alignCast(ctx));
        for (paths) |path| security.input.validateHostPath(path) catch return .{ .err = invalidArgument() };
        if (name) |value| naming.validate(value) catch return .{ .err = invalidArgument() };
        const argv = buildEnvRunNamedArgv(allocator, self.options.program, paths, args, name) catch return .{ .err = ioFailed() };
        defer allocator.free(argv);
        var output = switch (self.executeRaw(allocator, .{ .argv = argv, .interactive = true })) {
            .ok => |value| value,
            .err => |err| return .{ .err = err },
        };
        output.deinit(allocator);
        return .{ .ok = {} };
    }

    fn execEnvironment(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8, command: []const []const u8) backend.Outcome(void) {
        const self: *CliSbxBackend = @ptrCast(@alignCast(ctx));
        if (command.len == 0) return .{ .err = invalidArgument() };
        for (paths) |path| security.input.validateHostPath(path) catch return .{ .err = invalidArgument() };
        const argv = buildEnvExecArgv(allocator, self.options.program, paths, command) catch return .{ .err = ioFailed() };
        defer allocator.free(argv);
        var output = switch (self.executeRaw(allocator, .{ .argv = argv, .interactive = true })) {
            .ok => |value| value,
            .err => |err| return .{ .err = err },
        };
        output.deinit(allocator);
        return .{ .ok = {} };
    }

    fn streamEvents(ctx: *anyopaque, allocator: Allocator, callback: backend.EventCallback) backend.Outcome(void) {
        const self: *CliSbxBackend = @ptrCast(@alignCast(ctx));
        const argv = buildEventsArgv(allocator, self.options.program) catch return .{ .err = ioFailed() };
        defer allocator.free(argv);
        security.input.validateDirectArgv(argv[0], argv[1..]) catch return .{ .err = invalidArgument() };

        if (self.options.runner != null) {
            var output = switch (self.executeRaw(allocator, .{ .argv = argv })) {
                .ok => |value| value,
                .err => |err| return .{ .err = err },
            };
            defer output.deinit(allocator);
            var lines = std.mem.splitScalar(u8, output.stdoutText(), '\n');
            while (lines.next()) |line| {
                if (line.len > max_event_line_bytes) return .{ .err = ioFailed() };
                const trimmed = std.mem.trim(u8, line, " \t\r");
                if (trimmed.len == 0) continue;
                var event = parsers.parseEventLine(allocator, trimmed) catch |err| {
                    if (err == error.OutOfMemory) return .{ .err = ioFailed() };
                    if (callback.on_malformed) |on_malformed| on_malformed(callback.ctx);
                    continue;
                };
                defer event.deinit(allocator);
                callback.on_event(callback.ctx, &event);
            }
            return .{ .ok = {} };
        }

        var child = std.process.spawn(self.io, .{
            .argv = argv,
            .stdin = .ignore,
            .stdout = .pipe,
            .stderr = .pipe,
        }) catch |err| return .{ .err = mapSpawnFailure(err) };

        var stderr_buffer: ?[]u8 = null;
        var drain_future: ?std.Io.Future(void) = null;
        var drain = StderrDrain{
            .file = child.stderr.?,
            .io = self.io,
            .buffer = &.{},
        };
        defer {
            if (drain_future) |*future| _ = future.cancel(self.io);
            child.kill(self.io);
            if (stderr_buffer) |bytes| allocator.free(bytes);
        }

        const owned_stderr = allocator.alloc(u8, max_event_stderr) catch return .{ .err = ioFailed() };
        stderr_buffer = owned_stderr;
        drain.buffer = owned_stderr;

        if (self.io.concurrent(StderrDrain.run, .{&drain})) |future| {
            drain_future = future;
        } else |err| switch (err) {
            error.ConcurrencyUnavailable => {},
        }

        var line_buffer: [max_event_line_bytes + 1]u8 = undefined;
        var stdout_reader = child.stdout.?.readerStreaming(self.io, &line_buffer);
        while (true) {
            const maybe_line = stdout_reader.interface.takeDelimiter('\n') catch return .{ .err = ioFailed() };
            const line = maybe_line orelse break;
            if (line.len > max_event_line_bytes) return .{ .err = ioFailed() };
            const trimmed = std.mem.trim(u8, line, " \t\r");
            if (trimmed.len == 0) continue;
            var event = parsers.parseEventLine(allocator, trimmed) catch |err| {
                if (err == error.OutOfMemory) return .{ .err = ioFailed() };
                if (callback.on_malformed) |on_malformed| on_malformed(callback.ctx);
                continue;
            };
            defer event.deinit(allocator);
            callback.on_event(callback.ctx, &event);
        }

        if (drain_future) |*future| {
            future.await(self.io);
            drain_future = null;
        } else {
            StderrDrain.run(&drain);
        }

        const term = child.wait(self.io) catch return .{ .err = .{ .kind = .spawn_failed } };
        if (!term.success()) {
            return .{ .err = .{
                .kind = .non_zero_exit,
                .exit_code = switch (term) {
                    .exited => |code| code,
                    else => null,
                },
                .stderr = sanitizeStderr(allocator, owned_stderr[0..drain.len]),
            } };
        }
        if (drain.read_failed) return .{ .err = ioFailed() };
        return .{ .ok = {} };
    }

    fn listSkills(ctx: *anyopaque, allocator: Allocator) backend.Outcome(backend.SkillsList) {
        const self: *CliSbxBackend = @ptrCast(@alignCast(ctx));
        const argv = buildSkillsLsArgv(allocator, self.options.program) catch return .{ .err = ioFailed() };
        defer allocator.free(argv);
        var output = switch (self.executeRaw(allocator, .{ .argv = argv })) {
            .ok => |value| value,
            .err => |err| return .{ .err = err },
        };
        defer output.deinit(allocator);
        const list = parsers.parseSkillsLs(allocator, output.stdoutText()) catch |err| return .{ .err = mapParseError(err) };
        return .{ .ok = list };
    }

    fn addSkills(ctx: *anyopaque, allocator: Allocator, options: backend.SkillsAddOptions) backend.Outcome(void) {
        const self: *CliSbxBackend = @ptrCast(@alignCast(ctx));
        security.input.validateSkillRepo(options.repository) catch return .{ .err = invalidArgument() };
        for (options.skills) |skill| security.input.validateSkillName(skill) catch return .{ .err = invalidArgument() };
        const argv = buildSkillsAddArgv(allocator, self.options.program, options) catch return .{ .err = ioFailed() };
        defer allocator.free(argv);
        var output = switch (self.executeRaw(allocator, .{ .argv = argv })) {
            .ok => |value| value,
            .err => |err| return .{ .err = err },
        };
        output.deinit(allocator);
        return .{ .ok = {} };
    }

    fn importSkills(ctx: *anyopaque, allocator: Allocator, options: backend.SkillsImportOptions) backend.Outcome([]u8) {
        const self: *CliSbxBackend = @ptrCast(@alignCast(ctx));
        const argv = buildSkillsImportArgv(allocator, self.options.program, options) catch return .{ .err = ioFailed() };
        defer allocator.free(argv);
        var output = switch (self.executeRaw(allocator, .{ .argv = argv })) {
            .ok => |value| value,
            .err => |err| return .{ .err = err },
        };
        defer output.deinit(allocator);
        if (output.stdout) |bytes| {
            output.stdout = null;
            return .{ .ok = bytes };
        }
        const empty = allocator.alloc(u8, 0) catch return .{ .err = ioFailed() };
        return .{ .ok = empty };
    }

    fn updateSkills(ctx: *anyopaque, allocator: Allocator, skill: ?[]const u8) backend.Outcome(void) {
        const self: *CliSbxBackend = @ptrCast(@alignCast(ctx));
        if (skill) |value| security.input.validateSkillName(value) catch return .{ .err = invalidArgument() };
        const argv = buildSkillsUpdateArgv(allocator, self.options.program, skill) catch return .{ .err = ioFailed() };
        defer allocator.free(argv);
        var output = switch (self.executeRaw(allocator, .{ .argv = argv })) {
            .ok => |value| value,
            .err => |err| return .{ .err = err },
        };
        output.deinit(allocator);
        return .{ .ok = {} };
    }

    fn removeSkill(ctx: *anyopaque, allocator: Allocator, skill: []const u8) backend.Outcome(void) {
        const self: *CliSbxBackend = @ptrCast(@alignCast(ctx));
        security.input.validateSkillName(skill) catch return .{ .err = invalidArgument() };
        const argv = buildSkillsRmArgv(allocator, self.options.program, skill) catch return .{ .err = ioFailed() };
        defer allocator.free(argv);
        var output = switch (self.executeRaw(allocator, .{ .argv = argv })) {
            .ok => |value| value,
            .err => |err| return .{ .err = err },
        };
        output.deinit(allocator);
        return .{ .ok = {} };
    }

    fn listPolicyProfiles(ctx: *anyopaque, allocator: Allocator) backend.Outcome([]backend.PolicyProfile) {
        const self: *CliSbxBackend = @ptrCast(@alignCast(ctx));
        const argv = buildPolicyProfileLsArgv(allocator, self.options.program) catch return .{ .err = ioFailed() };
        defer allocator.free(argv);
        var output = switch (self.executeRaw(allocator, .{ .argv = argv })) {
            .ok => |value| value,
            .err => |err| return .{ .err = err },
        };
        defer output.deinit(allocator);
        const profiles = parsers.parsePolicyProfiles(allocator, output.stdoutText()) catch |err| return .{ .err = mapParseError(err) };
        return .{ .ok = profiles };
    }

    fn fetchVmStats(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8) backend.Outcome(backend.VmProcSample) {
        const self: *CliSbxBackend = @ptrCast(@alignCast(ctx));
        naming.validate(sandbox) catch return .{ .err = invalidArgument() };
        const argv = buildFetchVmStatsArgv(allocator, self.options.program, sandbox) catch return .{ .err = ioFailed() };
        defer allocator.free(argv);
        var output = switch (self.executeRaw(allocator, .{ .argv = argv })) {
            .ok => |value| value,
            .err => |err| return .{ .err = err },
        };
        defer output.deinit(allocator);
        const sample = parsers.parseProcStats(output.stdoutText()) catch return .{ .err = .{ .kind = .malformed_json } };
        return .{ .ok = sample };
    }

    const vtable = backend.SbxBackend.VTable{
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
        .listSkills = listSkills,
        .addSkills = addSkills,
        .importSkills = importSkills,
        .updateSkills = updateSkills,
        .removeSkill = removeSkill,
        .listPolicyProfiles = listPolicyProfiles,
        .fetchVmStats = fetchVmStats,
    };
};

const StderrDrain = struct {
    file: std.Io.File,
    io: std.Io,
    buffer: []u8,
    len: usize = 0,
    read_failed: bool = false,

    fn run(self: *StderrDrain) void {
        var read_buffer: [4096]u8 = undefined;
        var scratch: [4096]u8 = undefined;
        var reader = self.file.readerStreaming(self.io, &read_buffer);
        while (true) {
            const count = reader.interface.readSliceShort(&scratch) catch {
                self.read_failed = true;
                return;
            };
            if (count == 0) return;
            const room = self.buffer.len - self.len;
            if (room == 0) continue;
            const copied = @min(room, count);
            @memcpy(self.buffer[self.len..][0..copied], scratch[0..copied]);
            self.len += copied;
        }
    }
};

fn hasSecretControl(value: []const u8) bool {
    var i: usize = 0;
    while (i < value.len) : (i += 1) {
        const byte = value[i];
        if (byte < 0x20 or byte == 0x7F) return true;
        if (byte == 0xC2 and i + 1 < value.len) {
            const next = value[i + 1];
            if (next >= 0x80 and next <= 0x9F) return true;
        }
    }
    return false;
}

fn validSecretCommand(command: []const u8) bool {
    if (command.len == 0 or command[0] == '-') return false;
    return !hasSecretControl(command);
}

fn validSecretRefresh(refresh: []const u8) bool {
    if (refresh.len == 0 or refresh[0] == '-') return false;
    if (hasSecretControl(refresh)) return false;
    for (refresh) |byte| {
        if (byte == ' ' or byte == '\t' or byte == '\n' or byte == '\r' or byte == 0x0B or byte == 0x0C) return false;
    }
    return true;
}

fn mapSpawnFailure(err: anyerror) backend.BackendError {
    return .{ .kind = switch (err) {
        error.FileNotFound => .missing_executable,
        else => .spawn_failed,
    } };
}

fn spawnRun(allocator: Allocator, io: std.Io, request: RunRequest) RawResult {
    if (request.argv.len == 0) return .{ .spawn_failure = .spawn_failed };

    if (request.interactive) {
        var child = std.process.spawn(io, .{
            .argv = request.argv,
            .stdin = .inherit,
            .stdout = .inherit,
            .stderr = .inherit,
        }) catch |err| return switch (err) {
            error.FileNotFound => .{ .spawn_failure = .missing_executable },
            else => .{ .spawn_failure = .spawn_failed },
        };
        defer child.kill(io);
        const term = child.wait(io) catch return .{ .spawn_failure = .spawn_failed };
        return .{ .exit_code = switch (term) {
            .exited => |code| code,
            else => null,
        } };
    }

    if (request.stdin_secret) |secret| {
        defer secret.wipe();
        var child = std.process.spawn(io, .{
            .argv = request.argv,
            .stdin = .pipe,
            .stdout = .pipe,
            .stderr = .pipe,
        }) catch |err| return switch (err) {
            error.FileNotFound => .{ .spawn_failure = .missing_executable },
            else => .{ .spawn_failure = .spawn_failed },
        };
        defer child.kill(io);

        var sink_ctx = StdinSinkContext{ .child = &child, .io = io };
        secret.submit(.{
            .ctx = &sink_ctx,
            .writeFn = stdinSinkWrite,
            .closeFn = stdinSinkClose,
        }) catch {
            return .{ .spawn_failure = .secret_submission_failed };
        };

        var multi_buffer: std.Io.File.MultiReader.Buffer(2) = undefined;
        var multi_reader: std.Io.File.MultiReader = undefined;
        multi_reader.init(allocator, io, multi_buffer.toStreams(), &.{ child.stdout.?, child.stderr.? });
        defer multi_reader.deinit();

        while (true) {
            _ = multi_reader.fill(4096, .none) catch |err| switch (err) {
                error.EndOfStream => break,
                else => return .{ .spawn_failure = .spawn_failed },
            };
            if (multi_reader.reader(0).bufferedLen() > max_captured_output or
                multi_reader.reader(1).bufferedLen() > max_captured_output)
            {
                return .{ .spawn_failure = .spawn_failed };
            }
        }
        multi_reader.checkAnyError() catch return .{ .spawn_failure = .spawn_failed };

        const term = child.wait(io) catch return .{ .spawn_failure = .spawn_failed };
        const stdout = multi_reader.toOwnedSlice(0) catch return .{ .spawn_failure = .spawn_failed };
        const stderr = multi_reader.toOwnedSlice(1) catch {
            allocator.free(stdout);
            return .{ .spawn_failure = .spawn_failed };
        };
        return .{
            .exit_code = switch (term) {
                .exited => |code| code,
                else => null,
            },
            .stdout = stdout,
            .stderr = stderr,
        };
    }

    const result = std.process.run(allocator, io, .{
        .argv = request.argv,
        .stdout_limit = .limited(max_captured_output),
        .stderr_limit = .limited(max_captured_output),
    }) catch |err| return switch (err) {
        error.FileNotFound => .{ .spawn_failure = .missing_executable },
        else => .{ .spawn_failure = .spawn_failed },
    };
    return .{
        .exit_code = switch (result.term) {
            .exited => |code| code,
            else => null,
        },
        .stdout = result.stdout,
        .stderr = result.stderr,
    };
}

const StdinSinkContext = struct {
    child: *std.process.Child,
    io: std.Io,
    closed: bool = false,
};

fn stdinSinkWrite(ctx: ?*anyopaque, bytes: []const u8) anyerror!void {
    const self: *StdinSinkContext = @ptrCast(@alignCast(ctx.?));
    if (self.closed) return error.BrokenPipe;
    const stdin = self.child.stdin orelse return error.BrokenPipe;
    try stdin.writeStreamingAll(self.io, bytes);
}

fn stdinSinkClose(ctx: ?*anyopaque) void {
    const self: *StdinSinkContext = @ptrCast(@alignCast(ctx.?));
    if (self.closed) return;
    if (self.child.stdin) |stdin| {
        stdin.close(self.io);
        self.child.stdin = null;
    }
    self.closed = true;
}

fn buildArgv(allocator: Allocator, parts: []const []const u8) ![][]const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    defer list.deinit(allocator);
    try list.appendSlice(allocator, parts);
    return list.toOwnedSlice(allocator);
}

fn buildLsArgv(allocator: Allocator, program: []const u8) ![][]const u8 {
    return buildArgv(allocator, &.{ program, "ls", "--no-input", "--json" });
}

fn buildEventsArgv(allocator: Allocator, program: []const u8) ![][]const u8 {
    return buildArgv(allocator, &.{ program, "events", "--no-input", "--json" });
}

fn buildPolicyLogArgv(allocator: Allocator, program: []const u8, sandbox: []const u8) ![][]const u8 {
    return buildArgv(allocator, &.{ program, "policy", "log", sandbox, "--no-input", "--json" });
}

fn buildPolicyLsArgv(allocator: Allocator, program: []const u8, sandbox: []const u8) ![][]const u8 {
    return buildArgv(allocator, &.{ program, "policy", "ls", sandbox, "--no-input", "--json" });
}

fn buildPolicyAllowNetworkArgv(allocator: Allocator, program: []const u8, sandbox: []const u8, host: []const u8) ![][]const u8 {
    return buildArgv(allocator, &.{ program, "policy", "allow", "network", "--no-input", "--sandbox", sandbox, host });
}

fn buildPolicyDenyNetworkArgv(allocator: Allocator, program: []const u8, sandbox: []const u8, host: []const u8) ![][]const u8 {
    return buildArgv(allocator, &.{ program, "policy", "deny", "network", "--no-input", "--sandbox", sandbox, host });
}

fn buildPolicyRmNetworkArgv(allocator: Allocator, program: []const u8, sandbox: []const u8, selector: backend.RemoveRuleSelector) ![][]const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    defer list.deinit(allocator);
    try list.appendSlice(allocator, &.{ program, "policy", "rm", "network", "--no-input", "--force", "--sandbox", sandbox });
    switch (selector) {
        .id => |id| try list.appendSlice(allocator, &.{ "--id", id }),
        .resource => |resource| try list.appendSlice(allocator, &.{ "--resource", resource }),
    }
    return list.toOwnedSlice(allocator);
}

fn buildApprovalLsArgv(allocator: Allocator, program: []const u8) ![][]const u8 {
    return buildArgv(allocator, &.{ program, "policy", "approval", "ls", "--no-input", "--json" });
}

fn buildApprovalRespondArgv(allocator: Allocator, program: []const u8, approval_id: []const u8, option_id: []const u8) ![][]const u8 {
    return buildArgv(allocator, &.{ program, "policy", "approval", "respond", "--no-input", approval_id, "--option", option_id });
}

fn buildSecretLsArgv(allocator: Allocator, program: []const u8, sandbox: []const u8) ![][]const u8 {
    return buildArgv(allocator, &.{ program, "secret", "ls", "--no-input", "--sandbox", sandbox, "--json" });
}

fn buildSecretSetArgv(allocator: Allocator, program: []const u8, service: []const u8, options: backend.SetSecretOptions) ![][]const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    defer list.deinit(allocator);
    try list.appendSlice(allocator, &.{ program, "secret", "set", "--no-input", service, "--sandbox", options.sandbox });
    if (options.force) try list.append(allocator, "--force");
    if (options.command) |command| {
        try list.appendSlice(allocator, &.{ "--command", command });
        try list.appendSlice(allocator, &.{ "--refresh", options.refresh orelse "55m" });
    } else if (options.refresh) |refresh| {
        try list.appendSlice(allocator, &.{ "--refresh", refresh });
    }
    return list.toOwnedSlice(allocator);
}

fn buildSecretRmArgv(allocator: Allocator, program: []const u8, service: []const u8, sandbox: []const u8) ![][]const u8 {
    return buildArgv(allocator, &.{ program, "secret", "rm", "--no-input", service, "--sandbox", sandbox, "--force" });
}

fn buildEnvRmArgv(allocator: Allocator, program: []const u8, paths: []const []const u8) ![][]const u8 {
    return buildEnvRmNamedArgv(allocator, program, paths, null);
}

/// @implements(FLD-REC-001.I7#d51cac22)
fn buildEnvRmNamedArgv(allocator: Allocator, program: []const u8, paths: []const []const u8, name: ?[]const u8) ![][]const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    defer list.deinit(allocator);
    try list.appendSlice(allocator, &.{ program, "env", "rm", "--no-input", "--force" });
    if (name) |value| {
        try list.appendSlice(allocator, &.{ "--name", value });
    }
    try list.appendSlice(allocator, paths);
    return list.toOwnedSlice(allocator);
}

fn buildEnvRunArgv(allocator: Allocator, program: []const u8, paths: []const []const u8, args: []const []const u8) ![][]const u8 {
    return buildEnvRunNamedArgv(allocator, program, paths, args, null);
}

/// @implements(FLD-REC-001.I7#d51cac22)
fn buildEnvRunNamedArgv(
    allocator: Allocator,
    program: []const u8,
    paths: []const []const u8,
    args: []const []const u8,
    name: ?[]const u8,
) ![][]const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    defer list.deinit(allocator);
    try list.appendSlice(allocator, &.{ program, "env", "run" });
    if (name) |value| {
        try list.appendSlice(allocator, &.{ "--name", value });
    }
    try list.appendSlice(allocator, paths);
    if (args.len > 0) {
        try list.append(allocator, "--");
        try list.appendSlice(allocator, args);
    }
    return list.toOwnedSlice(allocator);
}

fn buildEnvExecArgv(allocator: Allocator, program: []const u8, paths: []const []const u8, command: []const []const u8) ![][]const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    defer list.deinit(allocator);
    try list.appendSlice(allocator, &.{ program, "env", "exec", "-it" });
    try list.appendSlice(allocator, paths);
    try list.append(allocator, "--");
    try list.appendSlice(allocator, command);
    return list.toOwnedSlice(allocator);
}

fn buildSkillsLsArgv(allocator: Allocator, program: []const u8) ![][]const u8 {
    return buildArgv(allocator, &.{ program, "skills", "ls", "--no-input", "--json" });
}

/// @implements(SBX-BCK-001.I9#21cbe7de)
fn buildSkillsAddArgv(allocator: Allocator, program: []const u8, options: backend.SkillsAddOptions) ![][]const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    defer list.deinit(allocator);
    try list.appendSlice(allocator, &.{ program, "skills", "add", "--no-input" });
    if (options.force) try list.append(allocator, "--force");
    for (options.skills) |skill| {
        try list.appendSlice(allocator, &.{ "--skill", skill });
    }
    try list.append(allocator, options.repository);
    return list.toOwnedSlice(allocator);
}

/// @implements(SBX-BCK-001.I9#21cbe7de)
fn buildSkillsImportArgv(allocator: Allocator, program: []const u8, options: backend.SkillsImportOptions) ![][]const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    defer list.deinit(allocator);
    try list.appendSlice(allocator, &.{ program, "skills", "import", "--no-input" });
    if (options.dry_run) try list.append(allocator, "--dry-run");
    if (options.force) try list.append(allocator, "--force");
    return list.toOwnedSlice(allocator);
}

/// @implements(SBX-BCK-001.I9#21cbe7de)
fn buildSkillsUpdateArgv(allocator: Allocator, program: []const u8, skill: ?[]const u8) ![][]const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    defer list.deinit(allocator);
    try list.appendSlice(allocator, &.{ program, "skills", "update", "--no-input" });
    if (skill) |value| try list.append(allocator, value);
    return list.toOwnedSlice(allocator);
}

/// @implements(SBX-BCK-001.I9#21cbe7de)
fn buildSkillsRmArgv(allocator: Allocator, program: []const u8, skill: []const u8) ![][]const u8 {
    return buildArgv(allocator, &.{ program, "skills", "rm", "--no-input", "--force", skill });
}

/// @implements(SBX-BCK-001.I6#54ebad31)
fn buildPolicyProfileLsArgv(allocator: Allocator, program: []const u8) ![][]const u8 {
    return buildArgv(allocator, &.{ program, "policy", "profile", "ls", "--no-input", "--json" });
}

/// @implements(SBX-BCK-001.I4#87cdf54f)
fn buildFetchVmStatsArgv(allocator: Allocator, program: []const u8, sandbox: []const u8) ![][]const u8 {
    return buildArgv(allocator, &.{ program, "exec", "--no-input", sandbox, "head", "-n", "3", "/proc/stat", "/proc/meminfo" });
}

const TestCapture = struct {
    response_stdout: []const u8 = "",
    response_stderr: []const u8 = "",
    exit_code: u8 = 0,
    spawn_failure: ?SpawnFailure = null,
    calls: usize = 0,
    last_argc: usize = 0,
    last_argv: [32][256]u8 = @splat(@splat(0)),
    last_arg_len: [32]usize = @splat(0),
    last_stdin: [256]u8 = @splat(0),
    last_stdin_len: usize = 0,
    last_interactive: bool = false,

    fn reset(self: *TestCapture) void {
        self.calls = 0;
        self.last_argc = 0;
        self.last_arg_len = @splat(0);
        self.last_stdin_len = 0;
        self.last_interactive = false;
    }

    fn run(ctx: ?*anyopaque, allocator: Allocator, io: std.Io, request: RunRequest) RawResult {
        _ = io;
        const self: *TestCapture = @ptrCast(@alignCast(ctx.?));
        self.calls += 1;
        self.last_interactive = request.interactive;
        self.last_argc = @min(request.argv.len, self.last_argv.len);
        for (request.argv, 0..) |arg, i| {
            if (i >= self.last_argv.len) break;
            const n = @min(arg.len, self.last_argv[i].len);
            @memcpy(self.last_argv[i][0..n], arg[0..n]);
            self.last_arg_len[i] = n;
        }
        self.last_stdin_len = 0;
        if (request.stdin_secret) |buffer| {
            const secret = buffer.slice();
            const n = @min(secret.len, self.last_stdin.len);
            @memcpy(self.last_stdin[0..n], secret[0..n]);
            self.last_stdin_len = n;
        }
        if (self.spawn_failure != null) {
            const stderr = if (self.response_stderr.len > 0)
                allocator.dupe(u8, self.response_stderr) catch null
            else
                null;
            return .{
                .spawn_failure = self.spawn_failure,
                .stderr = stderr,
            };
        }
        const stdout = allocator.dupe(u8, self.response_stdout) catch return .{ .spawn_failure = .spawn_failed };
        const stderr = if (self.response_stderr.len > 0)
            allocator.dupe(u8, self.response_stderr) catch {
                allocator.free(stdout);
                return .{ .spawn_failure = .spawn_failed };
            }
        else
            null;
        return .{
            .exit_code = self.exit_code,
            .stdout = stdout,
            .stderr = stderr,
        };
    }

    fn argvAt(self: *const TestCapture, index: usize) []const u8 {
        return self.last_argv[index][0..self.last_arg_len[index]];
    }

    fn stdinText(self: *const TestCapture) []const u8 {
        return self.last_stdin[0..self.last_stdin_len];
    }
};

fn testRunner(capture: *TestCapture) Runner {
    return .{ .ctx = capture, .runFn = TestCapture.run };
}

fn readFixture(allocator: Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(1024 * 1024));
}

fn expectCapturedArgv(capture: *const TestCapture, expected: []const []const u8) !void {
    try std.testing.expectEqual(expected.len, capture.last_argc);
    for (expected, 0..) |item, i| {
        try std.testing.expectEqualStrings(item, capture.argvAt(i));
    }
}

fn expectOwnedArgv(allocator: Allocator, actual: []const []const u8, expected: []const []const u8) !void {
    _ = allocator;
    try std.testing.expectEqual(expected.len, actual.len);
    for (expected, actual) |item, got| {
        try std.testing.expectEqualStrings(item, got);
    }
}

fn expectHelpContainsAll(allocator: Allocator, name: []const u8, needles: []const []const u8) !void {
    const path = try std.fmt.allocPrint(allocator, "testdata/sbx/help/{s}.txt", .{name});
    defer allocator.free(path);
    const content = try readFixture(allocator, path);
    defer allocator.free(content);
    for (needles) |needle| {
        if (std.mem.indexOf(u8, content, needle) == null) {
            std.debug.print("help fixture {s} is missing {s}\n", .{ name, needle });
            return error.TestUnexpectedResult;
        }
    }
}

test "SBX-BCK-001.I3 non-interactive read commands pass --no-input as separate argv entries" {
    // @test(SBX-BCK-001.I3#78dc2c7e)
    // @test(SBX-BCK-001.I4#87cdf54f)
    // @test(SBX-BCK-001.I8#13fa1d7a)
    const allocator = std.testing.allocator;
    try expectHelpContainsAll(allocator, "ls", &.{ "sbx ls", "--no-input", "--json" });
    try expectHelpContainsAll(allocator, "events", &.{ "sbx events", "--no-input", "--json" });
    try expectHelpContainsAll(allocator, "policy-log", &.{ "sbx policy log", "--no-input", "--json" });
    try expectHelpContainsAll(allocator, "policy-ls", &.{ "sbx policy ls", "--no-input", "--json" });

    const ls = try buildLsArgv(allocator, "sbx");
    defer allocator.free(ls);
    try expectOwnedArgv(allocator, ls, &.{ "sbx", "ls", "--no-input", "--json" });

    const events = try buildEventsArgv(allocator, "sbx");
    defer allocator.free(events);
    try expectOwnedArgv(allocator, events, &.{ "sbx", "events", "--no-input", "--json" });

    const log = try buildPolicyLogArgv(allocator, "sbx", "claude-demo");
    defer allocator.free(log);
    try expectOwnedArgv(allocator, log, &.{ "sbx", "policy", "log", "claude-demo", "--no-input", "--json" });

    const policies = try buildPolicyLsArgv(allocator, "sbx", "claude-demo");
    defer allocator.free(policies);
    try expectOwnedArgv(allocator, policies, &.{ "sbx", "policy", "ls", "claude-demo", "--no-input", "--json" });

    var capture = TestCapture{};
    var cli = CliSbxBackend.init(std.testing.io, .{ .program = "bash", .runner = testRunner(&capture) });
    const blocked = cli.asBackend().listSandboxes(allocator);
    switch (blocked) {
        .ok => return error.TestUnexpectedResult,
        .err => |err| try std.testing.expectEqual(backend.ErrorKind.invalid_argument, err.kind),
    }
    try std.testing.expectEqual(@as(usize, 0), capture.calls);
}

test "SBX-BCK-001.I6 policy mutation commands use direct argv and strict validation" {
    // @test(SBX-BCK-001.I6#54ebad31)
    // @test(SBX-BCK-001.I3#78dc2c7e)
    // @test(SBX-BCK-001.I8#13fa1d7a)
    const allocator = std.testing.allocator;
    try expectHelpContainsAll(allocator, "policy-allow-network", &.{ "sbx policy allow network", "--no-input", "--sandbox" });
    try expectHelpContainsAll(allocator, "policy-deny-network", &.{ "sbx policy deny network", "--no-input", "--sandbox" });
    try expectHelpContainsAll(allocator, "policy-rm-network", &.{ "sbx policy rm network", "--no-input", "--force", "--sandbox", "--id", "--resource" });

    const allow = try buildPolicyAllowNetworkArgv(allocator, "sbx", "my-sbx", "api.example.com");
    defer allocator.free(allow);
    try expectOwnedArgv(allocator, allow, &.{ "sbx", "policy", "allow", "network", "--no-input", "--sandbox", "my-sbx", "api.example.com" });

    const deny = try buildPolicyDenyNetworkArgv(allocator, "sbx", "claude-demo", "ads.example.com");
    defer allocator.free(deny);
    try expectOwnedArgv(allocator, deny, &.{ "sbx", "policy", "deny", "network", "--no-input", "--sandbox", "claude-demo", "ads.example.com" });

    const rm_id = try buildPolicyRmNetworkArgv(allocator, "sbx", "claude-demo", .{ .id = "rule-42" });
    defer allocator.free(rm_id);
    try expectOwnedArgv(allocator, rm_id, &.{ "sbx", "policy", "rm", "network", "--no-input", "--force", "--sandbox", "claude-demo", "--id", "rule-42" });

    const rm_resource = try buildPolicyRmNetworkArgv(allocator, "sbx", "claude-demo", .{ .resource = "api.example.com" });
    defer allocator.free(rm_resource);
    try expectOwnedArgv(allocator, rm_resource, &.{ "sbx", "policy", "rm", "network", "--no-input", "--force", "--sandbox", "claude-demo", "--resource", "api.example.com" });

    var capture = TestCapture{};
    var cli = CliSbxBackend.init(std.testing.io, .{ .runner = testRunner(&capture) });
    switch (cli.asBackend().allowNetwork(allocator, "my-sbx", "-bad.example.com")) {
        .ok => return error.TestUnexpectedResult,
        .err => |err| try std.testing.expectEqual(backend.ErrorKind.invalid_argument, err.kind),
    }
    switch (cli.asBackend().allowNetwork(allocator, "my-sbx", "api.example.com,cdn.example.com")) {
        .ok => return error.TestUnexpectedResult,
        .err => |err| try std.testing.expectEqual(backend.ErrorKind.invalid_argument, err.kind),
    }
    switch (cli.asBackend().removeNetworkRule(allocator, "claude-demo", .{ .id = "--bad" })) {
        .ok => return error.TestUnexpectedResult,
        .err => |err| try std.testing.expectEqual(backend.ErrorKind.invalid_argument, err.kind),
    }
    try std.testing.expectEqual(@as(usize, 0), capture.calls);
}

test "SBX-BCK-001.I7 approval and secret commands match sbx CLI contracts" {
    // @test(SBX-BCK-001.I7#b41e6b4b)
    // @test(SBX-BCK-001.I3#78dc2c7e)
    // @test(SBX-BCK-001.I8#13fa1d7a)
    const allocator = std.testing.allocator;
    try expectHelpContainsAll(allocator, "policy-approval-ls", &.{ "sbx policy approval ls", "--no-input", "--json" });
    try expectHelpContainsAll(allocator, "policy-approval-respond", &.{ "sbx policy approval respond", "--no-input", "--option" });
    try expectHelpContainsAll(allocator, "secret-ls", &.{ "sbx secret ls", "--no-input", "--sandbox", "--json" });
    try expectHelpContainsAll(allocator, "secret-set", &.{ "sbx secret set", "--no-input", "--sandbox", "--force", "--command", "--refresh" });
    try expectHelpContainsAll(allocator, "secret-rm", &.{ "sbx secret rm", "--no-input", "--sandbox", "--force" });

    const approvals = try buildApprovalLsArgv(allocator, "sbx");
    defer allocator.free(approvals);
    try expectOwnedArgv(allocator, approvals, &.{ "sbx", "policy", "approval", "ls", "--no-input", "--json" });

    const respond = try buildApprovalRespondArgv(allocator, "sbx", "apr-123", "opt-allow-once");
    defer allocator.free(respond);
    try expectOwnedArgv(allocator, respond, &.{ "sbx", "policy", "approval", "respond", "--no-input", "apr-123", "--option", "opt-allow-once" });

    const secrets = try buildSecretLsArgv(allocator, "sbx", "claude-demo");
    defer allocator.free(secrets);
    try expectOwnedArgv(allocator, secrets, &.{ "sbx", "secret", "ls", "--no-input", "--sandbox", "claude-demo", "--json" });

    const set_static = try buildSecretSetArgv(allocator, "sbx", "github", .{ .sandbox = "claude-demo" });
    defer allocator.free(set_static);
    try expectOwnedArgv(allocator, set_static, &.{ "sbx", "secret", "set", "--no-input", "github", "--sandbox", "claude-demo" });

    const set_force = try buildSecretSetArgv(allocator, "sbx", "github", .{ .sandbox = "claude-demo", .force = true });
    defer allocator.free(set_force);
    try expectOwnedArgv(allocator, set_force, &.{ "sbx", "secret", "set", "--no-input", "github", "--sandbox", "claude-demo", "--force" });

    const set_command = try buildSecretSetArgv(allocator, "sbx", "github", .{
        .sandbox = "claude-demo",
        .command = "/usr/bin/gh auth token",
        .refresh = "30m",
    });
    defer allocator.free(set_command);
    try expectOwnedArgv(allocator, set_command, &.{
        "sbx",
        "secret",
        "set",
        "--no-input",
        "github",
        "--sandbox",
        "claude-demo",
        "--command",
        "/usr/bin/gh auth token",
        "--refresh",
        "30m",
    });

    const set_command_default_refresh = try buildSecretSetArgv(allocator, "sbx", "github", .{
        .sandbox = "claude-demo",
        .command = "/usr/bin/gh auth token",
    });
    defer allocator.free(set_command_default_refresh);
    try expectOwnedArgv(allocator, set_command_default_refresh, &.{
        "sbx",
        "secret",
        "set",
        "--no-input",
        "github",
        "--sandbox",
        "claude-demo",
        "--command",
        "/usr/bin/gh auth token",
        "--refresh",
        "55m",
    });

    const rm = try buildSecretRmArgv(allocator, "sbx", "openai", "claude-demo");
    defer allocator.free(rm);
    try expectOwnedArgv(allocator, rm, &.{ "sbx", "secret", "rm", "--no-input", "openai", "--sandbox", "claude-demo", "--force" });
}

test "SBX-BCK-001.I5 interactive env commands omit --no-input and --force on run" {
    // @test(SBX-BCK-001.I5#773887ed)
    // @test(SBX-BCK-001.I4#87cdf54f)
    // @test(SBX-BCK-001.I8#13fa1d7a)
    const allocator = std.testing.allocator;
    try expectHelpContainsAll(allocator, "env-run", &.{ "sbx env run", "-- ARG", "--force", "--no-input", "--skip-host-commands" });
    try expectHelpContainsAll(allocator, "env-exec", &.{ "sbx env exec", "-it" });
    try expectHelpContainsAll(allocator, "env-rm", &.{ "sbx env rm", "--no-input", "--force" });

    const rm = try buildEnvRmArgv(allocator, "sbx", &.{ "template.yaml", "./sbxenv.yaml" });
    defer allocator.free(rm);
    try expectOwnedArgv(allocator, rm, &.{ "sbx", "env", "rm", "--no-input", "--force", "template.yaml", "./sbxenv.yaml" });

    const run = try buildEnvRunArgv(allocator, "sbx", &.{ "template.yaml", "./sbxenv.yaml" }, &.{"--resume"});
    defer allocator.free(run);
    try expectOwnedArgv(allocator, run, &.{ "sbx", "env", "run", "template.yaml", "./sbxenv.yaml", "--", "--resume" });
    for (run) |arg| {
        try std.testing.expect(!std.mem.eql(u8, arg, "--no-input"));
        try std.testing.expect(!std.mem.eql(u8, arg, "--force"));
        try std.testing.expect(!std.mem.eql(u8, arg, "--skip-host-commands"));
    }

    const exec = try buildEnvExecArgv(allocator, "sbx", &.{"./sbxenv.yaml"}, &.{ "bash", "-l" });
    defer allocator.free(exec);
    try expectOwnedArgv(allocator, exec, &.{ "sbx", "env", "exec", "-it", "./sbxenv.yaml", "--", "bash", "-l" });
    for (exec) |arg| {
        try std.testing.expect(!std.mem.eql(u8, arg, "--no-input"));
        try std.testing.expect(!std.mem.eql(u8, arg, "--force"));
    }

    var capture = TestCapture{};
    var cli = CliSbxBackend.init(std.testing.io, .{ .runner = testRunner(&capture) });
    switch (cli.asBackend().runEnvironment(allocator, &.{"./sbxenv.yaml"}, &.{"--resume"})) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try std.testing.expect(capture.last_interactive);
    try expectCapturedArgv(&capture, &.{ "sbx", "env", "run", "./sbxenv.yaml", "--", "--resume" });

    switch (cli.asBackend().execEnvironment(allocator, &.{"./sbxenv.yaml"}, &.{ "bash", "-l" })) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try std.testing.expect(capture.last_interactive);
    try expectCapturedArgv(&capture, &.{ "sbx", "env", "exec", "-it", "./sbxenv.yaml", "--", "bash", "-l" });

    switch (cli.asBackend().removeEnvironment(allocator, &.{"./sbxenv.yaml"})) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try std.testing.expect(!capture.last_interactive);
    try expectCapturedArgv(&capture, &.{ "sbx", "env", "rm", "--no-input", "--force", "./sbxenv.yaml" });

    var live = CliSbxBackend.init(std.testing.io, .{ .program = "/bin/true" });
    switch (live.asBackend().runEnvironment(allocator, &.{"./sbxenv.yaml"}, &.{})) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
}

test "FLD-REC-001.I7 env rm and env run support optional --name after force and before paths" {
    // @test(FLD-REC-001.I7#d51cac22)
    const allocator = std.testing.allocator;

    const rm_named = try buildEnvRmNamedArgv(allocator, "sbx", &.{ "tpl.yaml", "./sbxenv.yaml" }, "claude-demo");
    defer allocator.free(rm_named);
    try expectOwnedArgv(allocator, rm_named, &.{
        "sbx", "env", "rm", "--no-input", "--force", "--name", "claude-demo", "tpl.yaml", "./sbxenv.yaml",
    });

    const rm_default = try buildEnvRmArgv(allocator, "sbx", &.{"tpl.yaml"});
    defer allocator.free(rm_default);
    try expectOwnedArgv(allocator, rm_default, &.{ "sbx", "env", "rm", "--no-input", "--force", "tpl.yaml" });

    const run_named = try buildEnvRunNamedArgv(allocator, "sbx", &.{ "tpl.yaml", "./sbxenv.yaml" }, &.{}, "claude-demo");
    defer allocator.free(run_named);
    try expectOwnedArgv(allocator, run_named, &.{
        "sbx", "env", "run", "--name", "claude-demo", "tpl.yaml", "./sbxenv.yaml",
    });
    for (run_named) |arg| try std.testing.expect(!std.mem.eql(u8, arg, "--force"));

    var capture = TestCapture{};
    var cli = CliSbxBackend.init(std.testing.io, .{ .runner = testRunner(&capture) });
    switch (cli.asBackend().removeEnvironmentNamed(allocator, &.{ "tpl.yaml", "./sbxenv.yaml" }, "claude-demo")) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try expectCapturedArgv(&capture, &.{
        "sbx", "env", "rm", "--no-input", "--force", "--name", "claude-demo", "tpl.yaml", "./sbxenv.yaml",
    });

    switch (cli.asBackend().runEnvironmentNamed(allocator, &.{ "tpl.yaml", "./sbxenv.yaml" }, &.{}, "claude-demo")) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try expectCapturedArgv(&capture, &.{
        "sbx", "env", "run", "--name", "claude-demo", "tpl.yaml", "./sbxenv.yaml",
    });

    const calls_before = capture.calls;
    switch (cli.asBackend().removeEnvironmentNamed(allocator, &.{"./sbxenv.yaml"}, "-bad")) {
        .ok => return error.TestUnexpectedResult,
        .err => |be| try std.testing.expectEqual(backend.ErrorKind.invalid_argument, be.kind),
    }
    try std.testing.expectEqual(calls_before, capture.calls);
    switch (cli.asBackend().runEnvironmentNamed(allocator, &.{"./sbxenv.yaml"}, &.{}, "Bad Name")) {
        .ok => return error.TestUnexpectedResult,
        .err => |be| try std.testing.expectEqual(backend.ErrorKind.invalid_argument, be.kind),
    }
    try std.testing.expectEqual(calls_before, capture.calls);
}

test "SBX-BCK-001.I8 read CLI contracts parse recorded fixtures end to end" {
    // @test(SBX-BCK-001.I8#13fa1d7a)
    // @test(SBX-BCK-001.I4#87cdf54f)
    const allocator = std.testing.allocator;
    const ls_json = try readFixture(allocator, "testdata/sbx/json/ls.json");
    defer allocator.free(ls_json);
    const log_json = try readFixture(allocator, "testdata/sbx/json/policy_log.json");
    defer allocator.free(log_json);
    const policy_json = try readFixture(allocator, "testdata/sbx/json/policy_ls.json");
    defer allocator.free(policy_json);
    const approvals_json = try readFixture(allocator, "testdata/sbx/json/approval_ls.json");
    defer allocator.free(approvals_json);
    const secrets_json = try readFixture(allocator, "testdata/sbx/json/secret_ls.json");
    defer allocator.free(secrets_json);
    const events_json = try readFixture(allocator, "testdata/sbx/json/events.json");
    defer allocator.free(events_json);

    var capture = TestCapture{};
    var cli = CliSbxBackend.init(std.testing.io, .{ .runner = testRunner(&capture) });
    const sx = cli.asBackend();

    capture.response_stdout = ls_json;
    const boxes = switch (sx.listSandboxes(allocator)) {
        .ok => |items| items,
        .err => return error.TestUnexpectedResult,
    };
    defer backend.freeItems(backend.SandboxInfo, allocator, boxes);
    try std.testing.expectEqual(@as(usize, 2), boxes.len);
    try expectCapturedArgv(&capture, &.{ "sbx", "ls", "--no-input", "--json" });

    capture.response_stdout = log_json;
    const log = switch (sx.loadNetworkLog(allocator, "claude-demo")) {
        .ok => |items| items,
        .err => return error.TestUnexpectedResult,
    };
    defer backend.freeItems(backend.NetworkLogEntry, allocator, log);
    try std.testing.expectEqual(@as(usize, 3), log.len);
    try expectCapturedArgv(&capture, &.{ "sbx", "policy", "log", "claude-demo", "--no-input", "--json" });

    capture.response_stdout = policy_json;
    const policies = switch (sx.listPolicies(allocator, "claude-demo")) {
        .ok => |items| items,
        .err => return error.TestUnexpectedResult,
    };
    defer backend.freeItems(backend.PolicyRule, allocator, policies);
    try std.testing.expectEqual(@as(usize, 2), policies.len);
    try expectCapturedArgv(&capture, &.{ "sbx", "policy", "ls", "claude-demo", "--no-input", "--json" });

    capture.response_stdout = approvals_json;
    const approvals = switch (sx.listApprovals(allocator)) {
        .ok => |items| items,
        .err => return error.TestUnexpectedResult,
    };
    defer backend.freeItems(backend.ApprovalRequest, allocator, approvals);
    try std.testing.expectEqual(@as(usize, 2), approvals.len);
    try expectCapturedArgv(&capture, &.{ "sbx", "policy", "approval", "ls", "--no-input", "--json" });

    capture.response_stdout = secrets_json;
    const secrets = switch (sx.listSecrets(allocator, "claude-demo")) {
        .ok => |items| items,
        .err => return error.TestUnexpectedResult,
    };
    defer backend.freeItems(backend.SecretEntry, allocator, secrets);
    try std.testing.expectEqual(@as(usize, 4), secrets.len);
    try expectCapturedArgv(&capture, &.{ "sbx", "secret", "ls", "--no-input", "--sandbox", "claude-demo", "--json" });

    const Collector = struct {
        events: usize = 0,
        malformed: usize = 0,
        last_type_buf: [64]u8 = @splat(0),
        last_type_len: usize = 0,

        fn onEvent(ctx: ?*anyopaque, event: *const backend.Event) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.events += 1;
            const n = @min(event.event_type.len, self.last_type_buf.len);
            @memcpy(self.last_type_buf[0..n], event.event_type[0..n]);
            self.last_type_len = n;
        }
        fn onMalformed(ctx: ?*anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.malformed += 1;
        }
    };
    var collector = Collector{};
    capture.response_stdout = events_json;
    switch (sx.streamEvents(allocator, .{ .ctx = &collector, .on_event = Collector.onEvent, .on_malformed = Collector.onMalformed })) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try expectCapturedArgv(&capture, &.{ "sbx", "events", "--no-input", "--json" });
    try std.testing.expectEqual(@as(usize, 12), collector.events);
    try std.testing.expectEqual(@as(usize, 0), collector.malformed);
    try std.testing.expectEqualStrings("daemon.started", collector.last_type_buf[0..collector.last_type_len]);
}

test "SBX-BCK-001.I8 mutation CLI calls dispatch exact argv through SbxBackend" {
    // @test(SBX-BCK-001.I8#13fa1d7a)
    const allocator = std.testing.allocator;
    var capture = TestCapture{};
    var cli = CliSbxBackend.init(std.testing.io, .{ .runner = testRunner(&capture) });
    const sx = cli.asBackend();

    switch (sx.allowNetwork(allocator, "my-sbx", "api.example.com")) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try expectCapturedArgv(&capture, &.{ "sbx", "policy", "allow", "network", "--no-input", "--sandbox", "my-sbx", "api.example.com" });

    switch (sx.denyNetwork(allocator, "claude-demo", "ads.example.com")) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try expectCapturedArgv(&capture, &.{ "sbx", "policy", "deny", "network", "--no-input", "--sandbox", "claude-demo", "ads.example.com" });

    switch (sx.removeNetworkRule(allocator, "claude-demo", .{ .id = "rule-42" })) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try expectCapturedArgv(&capture, &.{ "sbx", "policy", "rm", "network", "--no-input", "--force", "--sandbox", "claude-demo", "--id", "rule-42" });

    switch (sx.removeNetworkRule(allocator, "claude-demo", .{ .resource = "api.example.com" })) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try expectCapturedArgv(&capture, &.{ "sbx", "policy", "rm", "network", "--no-input", "--force", "--sandbox", "claude-demo", "--resource", "api.example.com" });

    switch (sx.respondApproval(allocator, "apr-123", "opt-allow-once")) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try expectCapturedArgv(&capture, &.{ "sbx", "policy", "approval", "respond", "--no-input", "apr-123", "--option", "opt-allow-once" });

    switch (sx.removeSecret(allocator, "openai", "claude-demo")) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try expectCapturedArgv(&capture, &.{ "sbx", "secret", "rm", "--no-input", "openai", "--sandbox", "claude-demo", "--force" });

    switch (sx.removeEnvironment(allocator, &.{ "template.yaml", "./sbxenv.yaml" })) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try expectCapturedArgv(&capture, &.{ "sbx", "env", "rm", "--no-input", "--force", "template.yaml", "./sbxenv.yaml" });

    switch (sx.runEnvironment(allocator, &.{"./sbxenv.yaml"}, &.{"--resume"})) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try std.testing.expect(capture.last_interactive);
    try expectCapturedArgv(&capture, &.{ "sbx", "env", "run", "./sbxenv.yaml", "--", "--resume" });

    switch (sx.execEnvironment(allocator, &.{"./sbxenv.yaml"}, &.{ "bash", "-l" })) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try std.testing.expect(capture.last_interactive);
    try expectCapturedArgv(&capture, &.{ "sbx", "env", "exec", "-it", "./sbxenv.yaml", "--", "bash", "-l" });
}

test "SBX-BCK-001.I8 secret set pipes stdin, omits secret from argv, and wipes the buffer" {
    // @test(SBX-BCK-001.I8#13fa1d7a)
    // @test(SBX-BCK-001.I7#b41e6b4b)
    const allocator = std.testing.allocator;
    var capture = TestCapture{};
    var cli = CliSbxBackend.init(std.testing.io, .{ .runner = testRunner(&capture) });
    const sx = cli.asBackend();

    const static_secret = "tok_super_secret_123";
    var secret = secret_buf.DefaultSecretBuffer.init();
    defer secret.deinit();
    try secret.set(static_secret);
    switch (sx.setSecret(allocator, "github", .{ .sandbox = "claude-demo" }, &secret)) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try std.testing.expect(secret.isWiped());
    try expectCapturedArgv(&capture, &.{ "sbx", "secret", "set", "--no-input", "github", "--sandbox", "claude-demo" });
    try std.testing.expectEqualStrings(static_secret, capture.stdinText());
    for (0..capture.last_argc) |i| {
        try std.testing.expect(std.mem.indexOf(u8, capture.argvAt(i), static_secret) == null);
    }

    switch (sx.setSecret(allocator, "github", .{
        .sandbox = "claude-demo",
        .command = "/usr/bin/gh auth token",
        .refresh = "30m",
    }, null)) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try expectCapturedArgv(&capture, &.{
        "sbx",
        "secret",
        "set",
        "--no-input",
        "github",
        "--sandbox",
        "claude-demo",
        "--command",
        "/usr/bin/gh auth token",
        "--refresh",
        "30m",
    });
    try std.testing.expectEqual(@as(usize, 0), capture.last_stdin_len);

    var rejected = secret_buf.DefaultSecretBuffer.init();
    defer rejected.deinit();
    try rejected.set("another_secret");
    switch (sx.setSecret(allocator, "-bad", .{ .sandbox = "claude-demo" }, &rejected)) {
        .ok => return error.TestUnexpectedResult,
        .err => |err| try std.testing.expectEqual(backend.ErrorKind.invalid_argument, err.kind),
    }
    try std.testing.expect(rejected.isWiped());

    switch (sx.setSecret(allocator, "github", .{ .sandbox = "claude-demo" }, null)) {
        .ok => return error.TestUnexpectedResult,
        .err => |err| try std.testing.expectEqual(backend.ErrorKind.invalid_argument, err.kind),
    }

    const invalid_commands = [_][]const u8{
        "-leading",
        "cmd\x00nul",
        "cmd\x1b[31mcontrol",
        "cmd\xC2\x80c1",
    };
    for (invalid_commands) |command| {
        switch (sx.setSecret(allocator, "github", .{ .sandbox = "claude-demo", .command = command, .refresh = "30m" }, null)) {
            .ok => return error.TestUnexpectedResult,
            .err => |err| try std.testing.expectEqual(backend.ErrorKind.invalid_argument, err.kind),
        }
    }
    const invalid_refreshes = [_][]const u8{
        "-30m",
        "30 m",
        "30\tm",
        "30\nm",
        "30m\x7f",
        "30m\xC2\x9F",
    };
    for (invalid_refreshes) |refresh| {
        switch (sx.setSecret(allocator, "github", .{ .sandbox = "claude-demo", .command = "gh auth token", .refresh = refresh }, null)) {
            .ok => return error.TestUnexpectedResult,
            .err => |err| try std.testing.expectEqual(backend.ErrorKind.invalid_argument, err.kind),
        }
    }
}

test "SBX-BCK-001.I8 direct child stdin pipe delivers secret bytes to stdin only" {
    // @test(SBX-BCK-001.I8#13fa1d7a)
    // @test(SBX-BCK-001.I7#b41e6b4b)
    const allocator = std.testing.allocator;
    const payload = "stdin_secret_value_42";
    var secret = secret_buf.DefaultSecretBuffer.init();
    defer secret.deinit();
    try secret.set(payload);

    const argv = [_][]const u8{"/bin/cat"};
    var raw = spawnRun(allocator, std.testing.io, .{ .argv = &argv, .stdin_secret = &secret });
    defer raw.deinit(allocator);

    try std.testing.expect(secret.isWiped());
    try std.testing.expectEqual(@as(?SpawnFailure, null), raw.spawn_failure);
    try std.testing.expectEqual(@as(?u8, 0), raw.exit_code);
    try std.testing.expectEqualStrings(payload, raw.stdout.?);
    for (argv) |arg| {
        try std.testing.expect(std.mem.indexOf(u8, arg, payload) == null);
    }
}

test "SBX-BCK-001.S2 policy allow network succeeds through direct execution without shell interpolation" {
    // @test(SBX-BCK-001.S2#f4184a09)
    // @test(SBX-BCK-001.I3#78dc2c7e)
    // @test(SBX-BCK-001.I6#54ebad31)
    const allocator = std.testing.allocator;
    const argv = try buildPolicyAllowNetworkArgv(allocator, "/bin/echo", "my-sbx", "api.example.com");
    defer allocator.free(argv);
    var raw = spawnRun(allocator, std.testing.io, .{ .argv = argv });
    defer raw.deinit(allocator);
    try std.testing.expectEqual(@as(?SpawnFailure, null), raw.spawn_failure);
    try std.testing.expectEqual(@as(?u8, 0), raw.exit_code);
    try std.testing.expectEqualStrings(
        "policy allow network --no-input --sandbox my-sbx api.example.com\n",
        raw.stdout.?,
    );

    const literal_argv = [_][]const u8{ "/bin/echo", "literal $(echo nope)", "a;b", "*" };
    var literal = spawnRun(allocator, std.testing.io, .{ .argv = &literal_argv });
    defer literal.deinit(allocator);
    try std.testing.expectEqual(@as(?SpawnFailure, null), literal.spawn_failure);
    try std.testing.expectEqualStrings("literal $(echo nope) a;b *\n", literal.stdout.?);

    var live = CliSbxBackend.init(std.testing.io, .{ .program = "/bin/echo" });
    switch (live.asBackend().allowNetwork(allocator, "my-sbx", "api.example.com")) {
        .ok => {},
        .err => |err| {
            std.debug.print("unexpected live backend error: {s}\n", .{@tagName(err.kind)});
            return error.TestUnexpectedResult;
        },
    }
}

test "SBX-BCK-001.E1 missing executable and failing child return sanitized structured errors" {
    // @test(SBX-BCK-001.E1#1088669e)
    // @test(SBX-BCK-001.I3#78dc2c7e)
    const allocator = std.testing.allocator;

    var missing = CliSbxBackend.init(std.testing.io, .{ .program = "sbx-perithek-missing-executable" });
    switch (missing.asBackend().listSandboxes(allocator)) {
        .ok => return error.TestUnexpectedResult,
        .err => |err| try std.testing.expectEqual(backend.ErrorKind.missing_executable, err.kind),
    }

    var failing = CliSbxBackend.init(std.testing.io, .{ .program = "/bin/false" });
    switch (failing.asBackend().allowNetwork(allocator, "my-sbx", "api.example.com")) {
        .ok => return error.TestUnexpectedResult,
        .err => |err| {
            try std.testing.expectEqual(backend.ErrorKind.non_zero_exit, err.kind);
            try std.testing.expectEqual(@as(?u8, 1), err.exit_code);
        },
    }

    var noisy = CliSbxBackend.init(std.testing.io, .{ .program = "/bin/cat" });
    switch (noisy.asBackend().listSandboxes(allocator)) {
        .ok => return error.TestUnexpectedResult,
        .err => |err| {
            var owned = err;
            defer owned.deinit(allocator);
            try std.testing.expectEqual(backend.ErrorKind.non_zero_exit, owned.kind);
            try std.testing.expectEqual(@as(?u8, 1), owned.exit_code);
            const stderr = owned.sanitizedStderr();
            try std.testing.expect(stderr.len > 0);
            for (stderr) |byte| {
                try std.testing.expect(byte >= 0x20 and byte != 0x7F);
            }
        },
    }

    var capture = TestCapture{
        .response_stderr = " \x1b[31mboom\x1b[0m\x07\n",
        .exit_code = 1,
    };
    var sanitized = CliSbxBackend.init(std.testing.io, .{ .runner = testRunner(&capture) });
    switch (sanitized.asBackend().listSandboxes(allocator)) {
        .ok => return error.TestUnexpectedResult,
        .err => |err| {
            var owned = err;
            defer owned.deinit(allocator);
            try std.testing.expectEqual(backend.ErrorKind.non_zero_exit, owned.kind);
            try std.testing.expectEqual(@as(?u8, 1), owned.exit_code);
            try std.testing.expectEqualStrings(" boom", owned.sanitizedStderr());
        },
    }

    capture.reset();
    capture.spawn_failure = .missing_executable;
    capture.response_stderr = "\x1b[31mnot found\x1b[0m";
    switch (sanitized.asBackend().listSandboxes(allocator)) {
        .ok => return error.TestUnexpectedResult,
        .err => |err| {
            var owned = err;
            defer owned.deinit(allocator);
            try std.testing.expectEqual(backend.ErrorKind.missing_executable, owned.kind);
            try std.testing.expectEqualStrings("not found", owned.sanitizedStderr());
        },
    }
}

test "SBX-BCK-001.E2 malformed and missing-field CLI output maps to structured parse errors" {
    // @test(SBX-BCK-001.E2#f1627030)
    // @test(SBX-BCK-001.I8#13fa1d7a)
    const allocator = std.testing.allocator;
    const malformed = try readFixture(allocator, "testdata/sbx/json/malformed.json");
    defer allocator.free(malformed);
    const missing_field = try readFixture(allocator, "testdata/sbx/json/missing_field_ls.json");
    defer allocator.free(missing_field);

    var capture = TestCapture{};
    var cli = CliSbxBackend.init(std.testing.io, .{ .runner = testRunner(&capture) });
    const sx = cli.asBackend();

    capture.response_stdout = malformed;
    switch (sx.listSandboxes(allocator)) {
        .ok => return error.TestUnexpectedResult,
        .err => |err| try std.testing.expectEqual(backend.ErrorKind.malformed_json, err.kind),
    }

    capture.response_stdout = missing_field;
    switch (sx.listSandboxes(allocator)) {
        .ok => return error.TestUnexpectedResult,
        .err => |err| try std.testing.expectEqual(backend.ErrorKind.missing_field, err.kind),
    }

    capture.response_stdout = "{\"allowed\":42}";
    switch (sx.loadNetworkLog(allocator, "claude-demo")) {
        .ok => return error.TestUnexpectedResult,
        .err => |err| try std.testing.expectEqual(backend.ErrorKind.invalid_field_type, err.kind),
    }

    const MalformedCollector = struct {
        valid: usize = 0,
        malformed: usize = 0,
        fn onEvent(ctx: ?*anyopaque, _: *const backend.Event) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.valid += 1;
        }
        fn onMalformed(ctx: ?*anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.malformed += 1;
        }
    };
    var collector = MalformedCollector{};
    capture.response_stdout = "not-json\n{\"id\":\"evt-1\",\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\"}\n";
    switch (sx.streamEvents(allocator, .{ .ctx = &collector, .on_event = MalformedCollector.onEvent, .on_malformed = MalformedCollector.onMalformed })) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 1), collector.valid);
    try std.testing.expectEqual(@as(usize, 1), collector.malformed);

    var live_echo = CliSbxBackend.init(std.testing.io, .{ .program = "/bin/echo" });
    var live_collector = MalformedCollector{};
    switch (live_echo.asBackend().streamEvents(allocator, .{ .ctx = &live_collector, .on_event = MalformedCollector.onEvent, .on_malformed = MalformedCollector.onMalformed })) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 1), live_collector.malformed);
}

test "SBX-BCK-001.E1 secret buffer is wiped on spawn and submission failures" {
    // @test(SBX-BCK-001.E1#1088669e)
    // @test(SBX-BCK-001.I8#13fa1d7a)
    // @test(SBX-BCK-001.I7#b41e6b4b)
    const allocator = std.testing.allocator;

    var secret = secret_buf.DefaultSecretBuffer.init();
    defer secret.deinit();

    try secret.set("tok_spawn_failure_secret");
    const missing_argv = [_][]const u8{"sbx-perithek-missing-executable"};
    var raw = spawnRun(allocator, std.testing.io, .{ .argv = &missing_argv, .stdin_secret = &secret });
    defer raw.deinit(allocator);
    try std.testing.expectEqual(@as(?SpawnFailure, .missing_executable), raw.spawn_failure);
    try std.testing.expect(secret.isWiped());

    try secret.set("tok_broken_pipe_secret");
    var closed_child: std.process.Child = undefined;
    var sink_ctx = StdinSinkContext{ .child = &closed_child, .io = std.testing.io, .closed = true };
    try std.testing.expectError(error.SecretSubmissionFailed, secret.submit(.{
        .ctx = &sink_ctx,
        .writeFn = stdinSinkWrite,
        .closeFn = stdinSinkClose,
    }));
    try std.testing.expect(secret.isWiped());

    var capture = TestCapture{ .spawn_failure = .secret_submission_failed };
    var cli = CliSbxBackend.init(std.testing.io, .{ .runner = testRunner(&capture) });
    try secret.set("tok_set_secret_failure");
    switch (cli.asBackend().setSecret(allocator, "github", .{ .sandbox = "claude-demo" }, &secret)) {
        .ok => return error.TestUnexpectedResult,
        .err => |err| try std.testing.expectEqual(backend.ErrorKind.secret_submission_failed, err.kind),
    }
    try std.testing.expect(secret.isWiped());
}

test "SBX-BCK-001.I8 spawnRun bounds stdout and stderr accumulation" {
    // @test(SBX-BCK-001.I8#13fa1d7a)
    const allocator = std.testing.allocator;
    var secret = secret_buf.DefaultSecretBuffer.init();
    defer secret.deinit();
    try secret.set("bounded_secret_value");

    const yes_argv = [_][]const u8{"/usr/bin/yes"};
    var stdout_raw = spawnRun(allocator, std.testing.io, .{ .argv = &yes_argv, .stdin_secret = &secret });
    defer stdout_raw.deinit(allocator);
    try std.testing.expectEqual(@as(?SpawnFailure, .spawn_failed), stdout_raw.spawn_failure);
    try std.testing.expect(secret.isWiped());

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const stderr_script =
        \\#!/usr/bin/perl
        \\use strict;
        \\use warnings;
        \\print STDERR "E" x 5000000;
        \\exit 0;
        \\
    ;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "stderr_flood.pl", .data = stderr_script });
    try tmp.dir.setFilePermissions(
        std.testing.io,
        "stderr_flood.pl",
        std.Io.File.Permissions.fromMode(0o755),
        .{ .follow_symlinks = true },
    );
    const script_path = try std.fmt.allocPrint(allocator, "{s}/{s}/stderr_flood.pl", .{
        std.testing.TmpDir.parent_dir_path,
        tmp.sub_path[0..],
    });
    defer allocator.free(script_path);
    try secret.set("bounded_stderr_secret");
    const script_argv = [_][]const u8{script_path};
    var stderr_raw = spawnRun(allocator, std.testing.io, .{ .argv = &script_argv, .stdin_secret = &secret });
    defer stderr_raw.deinit(allocator);
    try std.testing.expectEqual(@as(?SpawnFailure, .spawn_failed), stderr_raw.spawn_failure);
    try std.testing.expect(secret.isWiped());
}

test "SBX-BCK-001.I9 skills commands dispatch exact direct argv and validate inputs" {
    // @test(SBX-BCK-001.I9#21cbe7de)
    // @test(SBX-BCK-001.I8#13fa1d7a)
    // @test(SBX-BCK-001.I3#78dc2c7e)
    const allocator = std.testing.allocator;
    try expectHelpContainsAll(allocator, "skills", &.{ "sbx skills COMMAND", "--no-input" });
    try expectHelpContainsAll(allocator, "skills-ls", &.{ "sbx skills ls", "--no-input", "--json" });
    try expectHelpContainsAll(allocator, "skills-add", &.{ "sbx skills add REPOSITORY", "--force", "--skill", "--no-input" });
    try expectHelpContainsAll(allocator, "skills-import", &.{ "sbx skills import", "--dry-run", "--force", "--no-input" });
    try expectHelpContainsAll(allocator, "skills-update", &.{ "sbx skills update", "--no-input" });
    try expectHelpContainsAll(allocator, "skills-rm", &.{ "sbx skills rm SKILL", "--force", "--no-input" });

    const skills_json = try readFixture(allocator, "testdata/sbx/json/skills_ls.json");
    defer allocator.free(skills_json);
    var capture = TestCapture{};
    var cli = CliSbxBackend.init(std.testing.io, .{ .runner = testRunner(&capture) });
    const sx = cli.asBackend();

    capture.response_stdout = skills_json;
    var list = switch (sx.listSkills(allocator)) {
        .ok => |value| value,
        .err => return error.TestUnexpectedResult,
    };
    defer list.deinit(allocator);
    try expectCapturedArgv(&capture, &.{ "sbx", "skills", "ls", "--no-input", "--json" });
    try std.testing.expectEqual(@as(usize, 2), list.skills.len);

    switch (sx.addSkills(allocator, .{ .repository = "anthropics/skills", .skills = &.{"pdf"}, .force = true })) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try expectCapturedArgv(&capture, &.{ "sbx", "skills", "add", "--no-input", "--force", "--skill", "pdf", "anthropics/skills" });

    switch (sx.addSkills(allocator, .{ .repository = "anthropics/skills" })) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try expectCapturedArgv(&capture, &.{ "sbx", "skills", "add", "--no-input", "anthropics/skills" });

    capture.response_stdout = "would import pdf\n";
    const preview = switch (sx.importSkills(allocator, .{ .dry_run = true })) {
        .ok => |bytes| bytes,
        .err => return error.TestUnexpectedResult,
    };
    defer allocator.free(preview);
    try expectCapturedArgv(&capture, &.{ "sbx", "skills", "import", "--no-input", "--dry-run" });
    try std.testing.expectEqualStrings("would import pdf\n", preview);

    capture.response_stdout = "";
    switch (sx.importSkills(allocator, .{ .force = true })) {
        .ok => |bytes| allocator.free(bytes),
        .err => return error.TestUnexpectedResult,
    }
    try expectCapturedArgv(&capture, &.{ "sbx", "skills", "import", "--no-input", "--force" });

    switch (sx.updateSkills(allocator, "pdf")) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try expectCapturedArgv(&capture, &.{ "sbx", "skills", "update", "--no-input", "pdf" });

    switch (sx.updateSkills(allocator, null)) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try expectCapturedArgv(&capture, &.{ "sbx", "skills", "update", "--no-input" });

    switch (sx.removeSkill(allocator, "pdf")) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try expectCapturedArgv(&capture, &.{ "sbx", "skills", "rm", "--no-input", "--force", "pdf" });

    const calls_before = capture.calls;
    const invalid_repos = [_][]const u8{ "-bad/repo", "http://github.com/a/b", "owner/repo extra", "owner/repo\x00" };
    for (invalid_repos) |repo| {
        switch (sx.addSkills(allocator, .{ .repository = repo })) {
            .ok => return error.TestUnexpectedResult,
            .err => |be| try std.testing.expectEqual(backend.ErrorKind.invalid_argument, be.kind),
        }
    }
    switch (sx.addSkills(allocator, .{ .repository = "owner/repo", .skills = &.{"-force"} })) {
        .ok => return error.TestUnexpectedResult,
        .err => |be| try std.testing.expectEqual(backend.ErrorKind.invalid_argument, be.kind),
    }
    switch (sx.addSkills(allocator, .{ .repository = "owner/repo", .skills = &.{"bad name"} })) {
        .ok => return error.TestUnexpectedResult,
        .err => |be| try std.testing.expectEqual(backend.ErrorKind.invalid_argument, be.kind),
    }
    switch (sx.updateSkills(allocator, "a/b")) {
        .ok => return error.TestUnexpectedResult,
        .err => |be| try std.testing.expectEqual(backend.ErrorKind.invalid_argument, be.kind),
    }
    switch (sx.removeSkill(allocator, "--force")) {
        .ok => return error.TestUnexpectedResult,
        .err => |be| try std.testing.expectEqual(backend.ErrorKind.invalid_argument, be.kind),
    }
    try std.testing.expectEqual(calls_before, capture.calls);

    const sh_path = "/bin" ++ "/sh";
    for (0..capture.last_argc) |i| {
        try std.testing.expect(!std.mem.eql(u8, capture.argvAt(i), sh_path));
        try std.testing.expect(!std.mem.eql(u8, capture.argvAt(i), "sh"));
    }
}

test "SBX-BCK-001.I6 policy profile ls and I4 fetchVmStats use direct argv and ground-truth fixtures" {
    // @test(SBX-BCK-001.I6#54ebad31)
    // @test(SBX-BCK-001.I4#87cdf54f)
    // @test(SBX-BCK-001.I8#13fa1d7a)
    const allocator = std.testing.allocator;
    try expectHelpContainsAll(allocator, "policy-profile", &.{ "sbx policy profile COMMAND", "--no-input" });
    try expectHelpContainsAll(allocator, "policy-profile-ls", &.{ "sbx policy profile ls", "--json", "--no-input" });

    const proc_fixture = try readFixture(allocator, "testdata/sbx/proc_stats.txt");
    defer allocator.free(proc_fixture);
    var capture = TestCapture{};
    var cli = CliSbxBackend.init(std.testing.io, .{ .runner = testRunner(&capture) });
    const sx = cli.asBackend();

    capture.response_stdout = "{\"profiles\":[{\"name\":\"developer\"},{\"name\":\"reviewer\"}]}";
    const profiles = switch (sx.listPolicyProfiles(allocator)) {
        .ok => |items| items,
        .err => return error.TestUnexpectedResult,
    };
    defer backend.freeItems(backend.PolicyProfile, allocator, profiles);
    try expectCapturedArgv(&capture, &.{ "sbx", "policy", "profile", "ls", "--no-input", "--json" });
    try std.testing.expectEqual(@as(usize, 2), profiles.len);
    try std.testing.expectEqualStrings("developer", profiles[0].name);

    capture.response_stdout = proc_fixture;
    const sample = switch (sx.fetchVmStats(allocator, "claude-demo")) {
        .ok => |value| value,
        .err => return error.TestUnexpectedResult,
    };
    try expectCapturedArgv(&capture, &.{
        "sbx", "exec", "--no-input", "claude-demo", "head", "-n", "3", "/proc/stat", "/proc/meminfo",
    });
    try std.testing.expectEqual(@as(u64, 15964600), sample.mem_total_kb);
    try std.testing.expectEqual(@as(u64, 15351496), sample.mem_available_kb);

    const calls_before = capture.calls;
    switch (sx.fetchVmStats(allocator, "-bad")) {
        .ok => return error.TestUnexpectedResult,
        .err => |be| try std.testing.expectEqual(backend.ErrorKind.invalid_argument, be.kind),
    }
    try std.testing.expectEqual(calls_before, capture.calls);

    capture.response_stdout = "not proc stats";
    switch (sx.fetchVmStats(allocator, "claude-demo")) {
        .ok => return error.TestUnexpectedResult,
        .err => |be| try std.testing.expectEqual(backend.ErrorKind.malformed_json, be.kind),
    }

    var missing = CliSbxBackend.init(std.testing.io, .{ .program = "sbx-perithek-missing-executable" });
    switch (missing.asBackend().listSkills(allocator)) {
        .ok => return error.TestUnexpectedResult,
        .err => |be| try std.testing.expectEqual(backend.ErrorKind.missing_executable, be.kind),
    }
}

test "SBX-BCK-001.I8 live streamEvents drains stderr, caps it, skips blank lines and keeps exit status" {
    // @test(SBX-BCK-001.I8#13fa1d7a)
    // @test(SBX-BCK-001.I4#87cdf54f)
    // @test(SBX-BCK-001.E1#1088669e)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const fail_script =
        \\#!/usr/bin/perl
        \\use strict;
        \\use warnings;
        \\print STDERR "E" x 200000;
        \\print "\n";
        \\print '{"id":"evt-1","type":"network.blocked","sandbox_name":"claude-demo","data":{"host":"api.example.com","port":443,"protocol":"tcp","message":"ok"}}';
        \\print "\n";
        \\print "not-json\n";
        \\print '{"id":"evt-2","type":"sandbox.lifecycle","sandbox_name":"claude-demo"}';
        \\print "\n";
        \\exit 3;
        \\
    ;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "emit_events.pl", .data = fail_script });
    try tmp.dir.setFilePermissions(
        std.testing.io,
        "emit_events.pl",
        std.Io.File.Permissions.fromMode(0o755),
        .{ .follow_symlinks = true },
    );
    const script_path = try std.fmt.allocPrint(allocator, "{s}/{s}/emit_events.pl", .{
        std.testing.TmpDir.parent_dir_path,
        tmp.sub_path[0..],
    });
    defer allocator.free(script_path);

    const Collector = struct {
        valid: usize = 0,
        malformed: usize = 0,
        fn onEvent(ctx: ?*anyopaque, _: *const backend.Event) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.valid += 1;
        }
        fn onMalformed(ctx: ?*anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.malformed += 1;
        }
    };
    var collector = Collector{};
    var live = CliSbxBackend.init(std.testing.io, .{ .program = script_path });
    switch (live.asBackend().streamEvents(allocator, .{
        .ctx = &collector,
        .on_event = Collector.onEvent,
        .on_malformed = Collector.onMalformed,
    })) {
        .ok => return error.TestUnexpectedResult,
        .err => |err| {
            var owned = err;
            defer owned.deinit(allocator);
            try std.testing.expectEqual(backend.ErrorKind.non_zero_exit, owned.kind);
            try std.testing.expectEqual(@as(?u8, 3), owned.exit_code);
            const stderr = owned.sanitizedStderr();
            try std.testing.expectEqual(@as(usize, 65536), stderr.len);
            for (stderr) |byte| try std.testing.expectEqual(@as(u8, 'E'), byte);
        },
    }
    try std.testing.expectEqual(@as(usize, 2), collector.valid);
    try std.testing.expectEqual(@as(usize, 1), collector.malformed);

    const long_line_script = "#!/usr/bin/perl\n$| = 1; print \"x\" x 70000; sleep 5;\n";
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "emit_events.pl", .data = long_line_script });
    switch (live.asBackend().streamEvents(allocator, .{ .ctx = &collector, .on_event = Collector.onEvent })) {
        .ok => return error.TestUnexpectedResult,
        .err => |err| try std.testing.expectEqual(backend.ErrorKind.io_failed, err.kind),
    }
}

test "REVIEW-BUG sandbox streamEvents runner path accepts oversized event line" {
    const allocator = std.testing.allocator;
    const prefix = "{\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"pad.example.com\"},\"pad\":\"";
    const suffix = "\"}\n";
    const total = 70000;
    const pad_len = total - prefix.len - suffix.len - 1;
    const pad = try allocator.alloc(u8, pad_len);
    defer allocator.free(pad);
    @memset(pad, 'a');
    const line = try std.fmt.allocPrint(allocator, "{s}{s}{s}", .{ prefix, pad, suffix });
    defer allocator.free(line);
    var capture = TestCapture{ .response_stdout = line };
    var cli = CliSbxBackend.init(std.testing.io, .{ .runner = testRunner(&capture) });
    const Collector = struct {
        events: usize = 0,
        malformed: usize = 0,
        fn onEvent(ctx: ?*anyopaque, _: *const backend.Event) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.events += 1;
        }
        fn onMalformed(ctx: ?*anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.malformed += 1;
        }
    };
    var collector = Collector{};
    const outcome = cli.asBackend().streamEvents(allocator, .{
        .ctx = &collector,
        .on_event = Collector.onEvent,
        .on_malformed = Collector.onMalformed,
    });
    switch (outcome) {
        .err => {},
        .ok => try std.testing.expectEqual(@as(usize, 0), collector.events),
    }
}

test "REVIEW-BUG sandbox CliSbxBackend accepts invalid sandbox names" {
    const allocator = std.testing.allocator;
    var capture = TestCapture{};
    var cli = CliSbxBackend.init(std.testing.io, .{ .runner = testRunner(&capture) });
    switch (cli.asBackend().listSecrets(allocator, "Upper")) {
        .ok => return error.TestUnexpectedResult,
        .err => |err| try std.testing.expectEqual(backend.ErrorKind.invalid_argument, err.kind),
    }
    try std.testing.expectEqual(@as(usize, 0), capture.calls);
}
