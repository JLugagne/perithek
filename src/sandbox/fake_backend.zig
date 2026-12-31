const std = @import("std");
const backend = @import("backend.zig");
const parsers = @import("json_parsers.zig");

const Allocator = std.mem.Allocator;

/// Recorded fixture bytes used by the deterministic fake backend.
pub const Fixtures = struct {
    ls_json: []const u8 = "[]",
    policy_log_json: []const u8 = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
    policy_ls_json: []const u8 = "{\"rules\":[]}",
    approvals_json: []const u8 = "[]",
    secrets_json: []const u8 = "{\"secrets\":[],\"custom_secrets\":[],\"shadowed_services\":[],\"env_only_count\":0}",
    events_json: []const u8 = "",
};

fn mapParseError(err: parsers.ParseError) backend.BackendError {
    return .{
        .kind = switch (err) {
            error.MalformedJson => .malformed_json,
            error.MissingField => .missing_field,
            error.InvalidFieldType => .invalid_field_type,
            error.OutOfMemory => .io_failed,
        },
    };
}

fn copySlice(dest: []u8, len: *usize, value: []const u8) void {
    const count = @min(dest.len, value.len);
    @memcpy(dest[0..count], value[0..count]);
    len.* = count;
}

/// Deterministic in-memory SbxBackend backed by recorded CLI fixtures. It never
/// launches an external process.
/// @implements(SBX-BCK-001.I2#da6dd14e)
pub const FakeSbxBackend = struct {
    fixtures: Fixtures = .{},
    process_launches: usize = 0,

    list_sandboxes_calls: usize = 0,
    network_log_loads: usize = 0,
    policy_list_calls: usize = 0,
    approval_list_calls: usize = 0,
    approval_responses: usize = 0,
    secret_lists: usize = 0,
    secret_sets: usize = 0,
    secret_removals: usize = 0,
    allow_calls: usize = 0,
    deny_calls: usize = 0,
    rule_removals: usize = 0,
    environment_removals: usize = 0,
    environment_runs: usize = 0,
    environment_execs: usize = 0,
    event_stream_calls: usize = 0,

    forced_error_kind: ?backend.ErrorKind = null,

    last_approval_id_buf: [256]u8 = @splat(0),
    last_approval_id_len: usize = 0,
    last_option_id_buf: [256]u8 = @splat(0),
    last_option_id_len: usize = 0,
    last_service_buf: [256]u8 = @splat(0),
    last_service_len: usize = 0,
    last_sandbox_buf: [256]u8 = @splat(0),
    last_sandbox_len: usize = 0,
    last_host_buf: [256]u8 = @splat(0),
    last_host_len: usize = 0,
    last_env_name_buf: [128]u8 = @splat(0),
    last_env_name_len: usize = 0,
    last_env_paths_buf: [4][256]u8 = @splat(@splat(0)),
    last_env_paths_len: [4]usize = @splat(0),
    last_env_paths_count: usize = 0,
    last_env_run_name_buf: [128]u8 = @splat(0),
    last_env_run_name_len: usize = 0,
    remove_environment_failures_remaining: usize = 0,

    /// @implements(SBX-BCK-001.I2#da6dd14e)
    pub fn init(fixtures: Fixtures) FakeSbxBackend {
        return .{ .fixtures = fixtures };
    }

    pub fn asBackend(self: *FakeSbxBackend) backend.SbxBackend {
        return .{ .ctx = self, .vtable = &vtable };
    }

    pub fn lastApprovalId(self: *const FakeSbxBackend) []const u8 {
        return self.last_approval_id_buf[0..self.last_approval_id_len];
    }

    pub fn lastOptionId(self: *const FakeSbxBackend) []const u8 {
        return self.last_option_id_buf[0..self.last_option_id_len];
    }

    pub fn lastService(self: *const FakeSbxBackend) []const u8 {
        return self.last_service_buf[0..self.last_service_len];
    }

    pub fn lastSandbox(self: *const FakeSbxBackend) []const u8 {
        return self.last_sandbox_buf[0..self.last_sandbox_len];
    }

    pub fn lastHost(self: *const FakeSbxBackend) []const u8 {
        return self.last_host_buf[0..self.last_host_len];
    }

    pub fn lastEnvironmentName(self: *const FakeSbxBackend) []const u8 {
        return self.last_env_name_buf[0..self.last_env_name_len];
    }

    pub fn lastEnvironmentPath(self: *const FakeSbxBackend, index: usize) ?[]const u8 {
        if (index >= self.last_env_paths_count or index >= self.last_env_paths_buf.len) return null;
        return self.last_env_paths_buf[index][0..self.last_env_paths_len[index]];
    }

    pub fn lastEnvironmentRunName(self: *const FakeSbxBackend) []const u8 {
        return self.last_env_run_name_buf[0..self.last_env_run_name_len];
    }

    fn maybeForcedError(self: *const FakeSbxBackend) ?backend.BackendError {
        if (self.forced_error_kind) |kind| return .{ .kind = kind };
        return null;
    }

    fn listSandboxes(ctx: *anyopaque, allocator: Allocator) backend.Outcome([]backend.SandboxInfo) {
        const self: *FakeSbxBackend = @ptrCast(@alignCast(ctx));
        self.list_sandboxes_calls += 1;
        if (self.maybeForcedError()) |err| return .{ .err = err };
        const items = parsers.parseLs(allocator, self.fixtures.ls_json) catch |err| return .{ .err = mapParseError(err) };
        return .{ .ok = items };
    }

    fn loadNetworkLog(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8) backend.Outcome([]backend.NetworkLogEntry) {
        const self: *FakeSbxBackend = @ptrCast(@alignCast(ctx));
        self.network_log_loads += 1;
        copySlice(&self.last_sandbox_buf, &self.last_sandbox_len, sandbox);
        if (self.maybeForcedError()) |err| return .{ .err = err };
        const items = parsers.parsePolicyLog(allocator, self.fixtures.policy_log_json) catch |err| return .{ .err = mapParseError(err) };
        return .{ .ok = items };
    }

    fn listPolicies(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8) backend.Outcome([]backend.PolicyRule) {
        const self: *FakeSbxBackend = @ptrCast(@alignCast(ctx));
        self.policy_list_calls += 1;
        copySlice(&self.last_sandbox_buf, &self.last_sandbox_len, sandbox);
        if (self.maybeForcedError()) |err| return .{ .err = err };
        const items = parsers.parsePolicyLs(allocator, self.fixtures.policy_ls_json) catch |err| return .{ .err = mapParseError(err) };
        return .{ .ok = items };
    }

    fn listApprovals(ctx: *anyopaque, allocator: Allocator) backend.Outcome([]backend.ApprovalRequest) {
        const self: *FakeSbxBackend = @ptrCast(@alignCast(ctx));
        self.approval_list_calls += 1;
        if (self.maybeForcedError()) |err| return .{ .err = err };
        const items = parsers.parseApprovalLs(allocator, self.fixtures.approvals_json) catch |err| return .{ .err = mapParseError(err) };
        return .{ .ok = items };
    }

    fn respondApproval(ctx: *anyopaque, allocator: Allocator, approval_id: []const u8, option_id: []const u8) backend.Outcome(void) {
        const self: *FakeSbxBackend = @ptrCast(@alignCast(ctx));
        _ = allocator;
        self.approval_responses += 1;
        copySlice(&self.last_approval_id_buf, &self.last_approval_id_len, approval_id);
        copySlice(&self.last_option_id_buf, &self.last_option_id_len, option_id);
        if (self.maybeForcedError()) |err| return .{ .err = err };
        return .{ .ok = {} };
    }

    fn listSecrets(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8) backend.Outcome([]backend.SecretEntry) {
        const self: *FakeSbxBackend = @ptrCast(@alignCast(ctx));
        self.secret_lists += 1;
        copySlice(&self.last_sandbox_buf, &self.last_sandbox_len, sandbox);
        if (self.maybeForcedError()) |err| return .{ .err = err };
        const items = parsers.parseSecretLs(allocator, self.fixtures.secrets_json) catch |err| return .{ .err = mapParseError(err) };
        return .{ .ok = items };
    }

    fn setSecret(ctx: *anyopaque, allocator: Allocator, service: []const u8, options: backend.SetSecretOptions, secret: ?*@import("security").secret_buf.DefaultSecretBuffer) backend.Outcome(void) {
        const self: *FakeSbxBackend = @ptrCast(@alignCast(ctx));
        _ = allocator;
        self.secret_sets += 1;
        copySlice(&self.last_service_buf, &self.last_service_len, service);
        copySlice(&self.last_sandbox_buf, &self.last_sandbox_len, options.sandbox);
        if (secret) |buffer| buffer.wipe();
        if (self.maybeForcedError()) |err| return .{ .err = err };
        return .{ .ok = {} };
    }

    fn removeSecret(ctx: *anyopaque, allocator: Allocator, service: []const u8, sandbox: []const u8) backend.Outcome(void) {
        const self: *FakeSbxBackend = @ptrCast(@alignCast(ctx));
        _ = allocator;
        self.secret_removals += 1;
        copySlice(&self.last_service_buf, &self.last_service_len, service);
        copySlice(&self.last_sandbox_buf, &self.last_sandbox_len, sandbox);
        if (self.maybeForcedError()) |err| return .{ .err = err };
        return .{ .ok = {} };
    }

    fn allowNetwork(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8, host: []const u8) backend.Outcome(void) {
        const self: *FakeSbxBackend = @ptrCast(@alignCast(ctx));
        _ = allocator;
        self.allow_calls += 1;
        copySlice(&self.last_sandbox_buf, &self.last_sandbox_len, sandbox);
        copySlice(&self.last_host_buf, &self.last_host_len, host);
        if (self.maybeForcedError()) |err| return .{ .err = err };
        return .{ .ok = {} };
    }

    fn denyNetwork(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8, host: []const u8) backend.Outcome(void) {
        const self: *FakeSbxBackend = @ptrCast(@alignCast(ctx));
        _ = allocator;
        self.deny_calls += 1;
        copySlice(&self.last_sandbox_buf, &self.last_sandbox_len, sandbox);
        copySlice(&self.last_host_buf, &self.last_host_len, host);
        if (self.maybeForcedError()) |err| return .{ .err = err };
        return .{ .ok = {} };
    }

    fn removeNetworkRule(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8, selector: backend.RemoveRuleSelector) backend.Outcome(void) {
        const self: *FakeSbxBackend = @ptrCast(@alignCast(ctx));
        _ = allocator;
        _ = selector;
        self.rule_removals += 1;
        copySlice(&self.last_sandbox_buf, &self.last_sandbox_len, sandbox);
        if (self.maybeForcedError()) |err| return .{ .err = err };
        return .{ .ok = {} };
    }

    fn removeEnvironment(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8) backend.Outcome(void) {
        return removeEnvironmentNamed(ctx, allocator, paths, null);
    }

    fn removeEnvironmentNamed(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8, name: ?[]const u8) backend.Outcome(void) {
        const self: *FakeSbxBackend = @ptrCast(@alignCast(ctx));
        _ = allocator;
        self.environment_removals += 1;
        self.last_env_name_len = 0;
        if (name) |value| {
            self.last_env_name_len = 0;
            copySlice(&self.last_env_name_buf, &self.last_env_name_len, value);
        }
        self.last_env_paths_count = @min(paths.len, self.last_env_paths_buf.len);
        for (0..self.last_env_paths_count) |i| {
            self.last_env_paths_len[i] = 0;
            copySlice(&self.last_env_paths_buf[i], &self.last_env_paths_len[i], paths[i]);
        }
        if (self.remove_environment_failures_remaining > 0) {
            self.remove_environment_failures_remaining -= 1;
            return .{ .err = .{ .kind = .non_zero_exit, .exit_code = 1 } };
        }
        if (self.maybeForcedError()) |err| return .{ .err = err };
        return .{ .ok = {} };
    }

    fn runEnvironment(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8, args: []const []const u8) backend.Outcome(void) {
        return runEnvironmentNamed(ctx, allocator, paths, args, null);
    }

    fn runEnvironmentNamed(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8, args: []const []const u8, name: ?[]const u8) backend.Outcome(void) {
        const self: *FakeSbxBackend = @ptrCast(@alignCast(ctx));
        _ = allocator;
        _ = paths;
        _ = args;
        self.environment_runs += 1;
        self.last_env_run_name_len = 0;
        if (name) |value| copySlice(&self.last_env_run_name_buf, &self.last_env_run_name_len, value);
        if (self.maybeForcedError()) |err| return .{ .err = err };
        return .{ .ok = {} };
    }

    fn execEnvironment(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8, command: []const []const u8) backend.Outcome(void) {
        const self: *FakeSbxBackend = @ptrCast(@alignCast(ctx));
        _ = allocator;
        _ = paths;
        _ = command;
        self.environment_execs += 1;
        if (self.maybeForcedError()) |err| return .{ .err = err };
        return .{ .ok = {} };
    }

    fn streamEvents(ctx: *anyopaque, allocator: Allocator, callback: backend.EventCallback) backend.Outcome(void) {
        const self: *FakeSbxBackend = @ptrCast(@alignCast(ctx));
        self.event_stream_calls += 1;
        if (self.maybeForcedError()) |err| return .{ .err = err };
        var lines = std.mem.splitScalar(u8, self.fixtures.events_json, '\n');
        while (lines.next()) |line| {
            const trimmed = std.mem.trim(u8, line, " \t\r");
            if (trimmed.len == 0) continue;
            var event = parsers.parseEventLine(allocator, trimmed) catch |err| {
                if (err == error.OutOfMemory) return .{ .err = mapParseError(err) };
                if (callback.on_malformed) |on_malformed| on_malformed(callback.ctx);
                continue;
            };
            defer event.deinit(allocator);
            callback.on_event(callback.ctx, &event);
        }
        return .{ .ok = {} };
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
    };
};

test "FLD-REC-001.I7 fake records optional env rm/run names and supports failure injection" {
    // @test(FLD-REC-001.I7#d51cac22)
    const allocator = std.testing.allocator;
    var fake = FakeSbxBackend.init(.{});
    fake.remove_environment_failures_remaining = 1;
    const sx = fake.asBackend();

    switch (sx.removeEnvironmentNamed(allocator, &.{ "tpl.yaml", "./sbxenv.yaml" }, "claude-demo")) {
        .ok => return error.TestUnexpectedResult,
        .err => |be| try std.testing.expectEqual(backend.ErrorKind.non_zero_exit, be.kind),
    }
    try std.testing.expectEqual(@as(usize, 1), fake.environment_removals);
    try std.testing.expectEqualStrings("claude-demo", fake.lastEnvironmentName());
    try std.testing.expectEqualStrings("tpl.yaml", fake.lastEnvironmentPath(0).?);
    try std.testing.expectEqualStrings("./sbxenv.yaml", fake.lastEnvironmentPath(1).?);

    switch (sx.removeEnvironmentNamed(allocator, &.{ "tpl.yaml", "./sbxenv.yaml" }, "claude-demo")) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 2), fake.environment_removals);
    try std.testing.expectEqualStrings("claude-demo", fake.lastEnvironmentName());

    switch (sx.removeEnvironment(allocator, &.{"./sbxenv.yaml"})) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 0), fake.lastEnvironmentName().len);
    try std.testing.expectEqualStrings("./sbxenv.yaml", fake.lastEnvironmentPath(0).?);

    switch (sx.runEnvironmentNamed(allocator, &.{ "tpl.yaml", "./sbxenv.yaml" }, &.{}, "claude-demo")) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqualStrings("claude-demo", fake.lastEnvironmentRunName());
    try std.testing.expectEqual(@as(usize, 1), fake.environment_runs);
}

test "SBX-BCK-001.S1 fixture fake supports network log, approval response, and secret list with zero launches" {
    // @test(SBX-BCK-001.S1#367b0b2b)
    // @test(SBX-BCK-001.I2#da6dd14e)
    const fixture = struct {
        fn read(allocator: Allocator, path: []const u8) ![]u8 {
            return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(1024 * 1024));
        }
    };
    const log_json = try fixture.read(std.testing.allocator, "testdata/sbx/json/policy_log.json");
    defer std.testing.allocator.free(log_json);
    const approvals_json = try fixture.read(std.testing.allocator, "testdata/sbx/json/approval_ls.json");
    defer std.testing.allocator.free(approvals_json);
    const secrets_json = try fixture.read(std.testing.allocator, "testdata/sbx/json/secret_ls.json");
    defer std.testing.allocator.free(secrets_json);

    var fake = FakeSbxBackend.init(.{
        .policy_log_json = log_json,
        .approvals_json = approvals_json,
        .secrets_json = secrets_json,
    });
    const sx = fake.asBackend();

    const log = switch (sx.loadNetworkLog(std.testing.allocator, "claude-demo")) {
        .ok => |items| items,
        .err => |err| {
            std.debug.print("unexpected backend error: {s}\n", .{@tagName(err.kind)});
            return error.TestUnexpectedResult;
        },
    };
    defer backend.freeItems(backend.NetworkLogEntry, std.testing.allocator, log);
    try std.testing.expectEqual(@as(usize, 3), log.len);
    try std.testing.expectEqualStrings("api.example.com", log[0].host);
    try std.testing.expectEqual(backend.Decision.allow, log[0].decision);
    try std.testing.expectEqualStrings("registry.npmjs.org", log[1].host);
    try std.testing.expectEqual(backend.Decision.deny, log[1].decision);
    try std.testing.expectEqual(@as(u64, 3), log[1].count);
    try std.testing.expectEqualStrings("claude-demo", fake.lastSandbox());

    switch (sx.respondApproval(std.testing.allocator, "apr-123", "opt-allow-once")) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqualStrings("apr-123", fake.lastApprovalId());
    try std.testing.expectEqualStrings("opt-allow-once", fake.lastOptionId());

    const secrets = switch (sx.listSecrets(std.testing.allocator, "claude-demo")) {
        .ok => |items| items,
        .err => return error.TestUnexpectedResult,
    };
    defer backend.freeItems(backend.SecretEntry, std.testing.allocator, secrets);
    try std.testing.expectEqual(@as(usize, 4), secrets.len);
    try std.testing.expectEqualStrings("openrouter", secrets[0].name);
    try std.testing.expectEqualStrings("command", secrets[1].kind);
    try std.testing.expectEqualStrings("anthropic", secrets[1].name);
    try std.testing.expect(secrets[3].custom);
    try std.testing.expectEqualStrings("claude-demo", fake.lastSandbox());

    try std.testing.expectEqual(@as(usize, 0), fake.process_launches);
    try std.testing.expectEqual(@as(usize, 1), fake.network_log_loads);
    try std.testing.expectEqual(@as(usize, 1), fake.approval_responses);
    try std.testing.expectEqual(@as(usize, 1), fake.secret_lists);
}

test "SBX-BCK-001.I2 fake streamEvents matches CLI malformed and blank line handling" {
    // @test(SBX-BCK-001.I2#da6dd14e)
    const events_fixture =
        "\n" ++
        "{\"id\":\"evt-1\",\"type\":\"sandbox.lifecycle\",\"sandbox_name\":\"claude-demo\",\"data\":{}}\n" ++
        "not-json\n" ++
        "   \r\n" ++
        "{\"id\":\"evt-2\",\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"api.example.com\"}}\n";
    var fake = FakeSbxBackend.init(.{ .events_json = events_fixture });
    const Collector = struct {
        events: usize = 0,
        malformed: usize = 0,
        last_type: [64]u8 = @splat(0),
        last_type_len: usize = 0,
        fn onEvent(ctx: ?*anyopaque, event: *const backend.Event) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.events += 1;
            const n = @min(event.event_type.len, self.last_type.len);
            @memcpy(self.last_type[0..n], event.event_type[0..n]);
            self.last_type_len = n;
        }
        fn onMalformed(ctx: ?*anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.malformed += 1;
        }
    };
    var collector = Collector{};
    switch (fake.asBackend().streamEvents(std.testing.allocator, .{ .ctx = &collector, .on_event = Collector.onEvent, .on_malformed = Collector.onMalformed })) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 2), collector.events);
    try std.testing.expectEqual(@as(usize, 1), collector.malformed);
    try std.testing.expectEqualStrings("network.blocked", collector.last_type[0..collector.last_type_len]);
}

test "SBX-BCK-001.I2 fake records last sandbox for log, policies and secrets" {
    // @test(SBX-BCK-001.I2#da6dd14e)
    var fake = FakeSbxBackend.init(.{});
    const sx = fake.asBackend();

    const log = switch (sx.loadNetworkLog(std.testing.allocator, "sandbox-alpha")) {
        .ok => |items| items,
        .err => return error.TestUnexpectedResult,
    };
    defer backend.freeItems(backend.NetworkLogEntry, std.testing.allocator, log);
    try std.testing.expectEqualStrings("sandbox-alpha", fake.lastSandbox());

    const policies = switch (sx.listPolicies(std.testing.allocator, "sandbox-beta")) {
        .ok => |items| items,
        .err => return error.TestUnexpectedResult,
    };
    defer backend.freeItems(backend.PolicyRule, std.testing.allocator, policies);
    try std.testing.expectEqualStrings("sandbox-beta", fake.lastSandbox());

    const secrets = switch (sx.listSecrets(std.testing.allocator, "sandbox-gamma")) {
        .ok => |items| items,
        .err => return error.TestUnexpectedResult,
    };
    defer backend.freeItems(backend.SecretEntry, std.testing.allocator, secrets);
    try std.testing.expectEqualStrings("sandbox-gamma", fake.lastSandbox());
}
