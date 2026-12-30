const std = @import("std");
const security = @import("security");
const secret_buf = security.secret_buf;

/// Structured failure returned by any SbxBackend operation.
pub const ErrorKind = enum {
    missing_executable,
    spawn_failed,
    non_zero_exit,
    invalid_argument,
    malformed_json,
    missing_field,
    invalid_field_type,
    secret_submission_failed,
    io_failed,
};

/// Structured backend error carrying sanitized diagnostics. `stderr` never
/// contains raw terminal escape sequences or control characters.
pub const BackendError = struct {
    kind: ErrorKind,
    exit_code: ?u8 = null,
    stderr: ?[]u8 = null,

    pub fn deinit(self: *BackendError, allocator: std.mem.Allocator) void {
        if (self.stderr) |value| allocator.free(value);
        self.stderr = null;
    }

    pub fn sanitizedStderr(self: *const BackendError) []const u8 {
        return self.stderr orelse "";
    }

    pub fn summary(self: *const BackendError) []const u8 {
        return switch (self.kind) {
            .missing_executable => "sbx executable not found",
            .spawn_failed => "failed to launch sbx",
            .non_zero_exit => "sbx command failed",
            .invalid_argument => "invalid sbx argument",
            .malformed_json => "malformed sbx JSON response",
            .missing_field => "sbx JSON response is missing a required field",
            .invalid_field_type => "sbx JSON response has an invalid field type",
            .secret_submission_failed => "secret submission failed",
            .io_failed => "sbx I/O failed",
        };
    }
};

/// Result wrapper that makes structured backend errors explicit without
/// dropping diagnostics into an error set.
pub fn Outcome(comptime T: type) type {
    return union(enum) {
        ok: T,
        err: BackendError,
    };
}

pub const SandboxInfo = struct {
    name: []u8,
    agent: []u8,
    status: []u8,
    workspace: ?[]u8 = null,
    ports: [][]u8 = &.{},

    pub fn deinit(self: *SandboxInfo, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        allocator.free(self.agent);
        allocator.free(self.status);
        if (self.workspace) |workspace| allocator.free(workspace);
        for (self.ports) |port| allocator.free(port);
        if (self.ports.len > 0) allocator.free(self.ports);
    }
};

pub const Decision = enum { allow, deny };

pub const NetworkLogEntry = struct {
    host: []u8,
    decision: Decision,
    rule: ?[]u8 = null,
    proxy: ?[]u8 = null,
    protocol: ?[]u8 = null,
    port: ?u16 = null,
    request_count: u64 = 0,
    timestamp: ?[]u8 = null,

    pub fn deinit(self: *NetworkLogEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.host);
        if (self.rule) |value| allocator.free(value);
        if (self.proxy) |value| allocator.free(value);
        if (self.protocol) |value| allocator.free(value);
        if (self.timestamp) |value| allocator.free(value);
    }
};

pub const PolicyRule = struct {
    policy: ?[]u8 = null,
    policy_id: ?[]u8 = null,
    rule_id: ?[]u8 = null,
    decision: []u8,
    resource: []u8,
    rule_type: []u8,
    source: ?[]u8 = null,
    scope: ?[]u8 = null,
    sandbox: ?[]u8 = null,
    protocol: ?[]u8 = null,

    pub fn deinit(self: *PolicyRule, allocator: std.mem.Allocator) void {
        if (self.policy) |value| allocator.free(value);
        if (self.policy_id) |value| allocator.free(value);
        if (self.rule_id) |value| allocator.free(value);
        allocator.free(self.decision);
        allocator.free(self.resource);
        allocator.free(self.rule_type);
        if (self.source) |value| allocator.free(value);
        if (self.scope) |value| allocator.free(value);
        if (self.sandbox) |value| allocator.free(value);
        if (self.protocol) |value| allocator.free(value);
    }
};

pub const ApprovalOption = struct {
    id: []u8,
    label: []u8,
    kind: []u8,

    pub fn deinit(self: *ApprovalOption, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        allocator.free(self.label);
        allocator.free(self.kind);
    }
};

pub const ApprovalRequest = struct {
    id: []u8,
    sandbox: []u8,
    request_type: ?[]u8 = null,
    title: ?[]u8 = null,
    created_at: ?[]u8 = null,
    options: []ApprovalOption,

    pub fn deinit(self: *ApprovalRequest, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        allocator.free(self.sandbox);
        if (self.request_type) |value| allocator.free(value);
        if (self.title) |value| allocator.free(value);
        if (self.created_at) |value| allocator.free(value);
        for (self.options) |*option| option.deinit(allocator);
        if (self.options.len > 0) allocator.free(self.options);
    }
};

pub const SecretEntry = struct {
    service: []u8,
    kind: []u8,
    mode: []u8,
    scope: ?[]u8 = null,
    sandbox: ?[]u8 = null,
    refresh: ?[]u8 = null,
    command: ?[]u8 = null,

    pub fn deinit(self: *SecretEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.service);
        allocator.free(self.kind);
        allocator.free(self.mode);
        if (self.scope) |value| allocator.free(value);
        if (self.sandbox) |value| allocator.free(value);
        if (self.refresh) |value| allocator.free(value);
        if (self.command) |value| allocator.free(value);
    }
};

pub const Event = struct {
    event_type: []u8,
    sandbox: []u8,
    id: ?[]u8 = null,
    action: ?[]u8 = null,
    host: ?[]u8 = null,
    message: ?[]u8 = null,
    timestamp: ?[]u8 = null,
    port: ?u16 = null,
    protocol: ?[]u8 = null,

    pub fn deinit(self: *Event, allocator: std.mem.Allocator) void {
        allocator.free(self.event_type);
        allocator.free(self.sandbox);
        if (self.id) |value| allocator.free(value);
        if (self.action) |value| allocator.free(value);
        if (self.host) |value| allocator.free(value);
        if (self.message) |value| allocator.free(value);
        if (self.timestamp) |value| allocator.free(value);
        if (self.protocol) |value| allocator.free(value);
    }
};

pub const SetSecretOptions = struct {
    sandbox: []const u8,
    force: bool = false,
    command: ?[]const u8 = null,
    refresh: ?[]const u8 = null,
};

pub const RemoveRuleSelector = union(enum) {
    id: []const u8,
    resource: []const u8,
};

pub const EventCallback = struct {
    ctx: ?*anyopaque,
    on_event: *const fn (ctx: ?*anyopaque, event: *const Event) void,
    on_malformed: ?*const fn (ctx: ?*anyopaque) void = null,
};

/// Runtime-vtable interface for every sbx command and event stream call.
/// Application and TUI modules depend on this value instead of process APIs.
/// @implements(SBX-BCK-001#d783404f)
/// @implements(SBX-BCK-001.I1#4963f4f3)
pub const SbxBackend = struct {
    ctx: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        listSandboxes: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator) Outcome([]SandboxInfo),
        loadNetworkLog: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, sandbox: []const u8) Outcome([]NetworkLogEntry),
        listPolicies: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, sandbox: []const u8) Outcome([]PolicyRule),
        listApprovals: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator) Outcome([]ApprovalRequest),
        respondApproval: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, approval_id: []const u8, option_id: []const u8) Outcome(void),
        listSecrets: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, sandbox: []const u8) Outcome([]SecretEntry),
        setSecret: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, service: []const u8, options: SetSecretOptions, secret: ?*secret_buf.DefaultSecretBuffer) Outcome(void),
        removeSecret: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, service: []const u8, sandbox: []const u8) Outcome(void),
        allowNetwork: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, sandbox: []const u8, host: []const u8) Outcome(void),
        denyNetwork: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, sandbox: []const u8, host: []const u8) Outcome(void),
        removeNetworkRule: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, sandbox: []const u8, selector: RemoveRuleSelector) Outcome(void),
        removeEnvironment: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, paths: []const []const u8) Outcome(void),
        runEnvironment: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, paths: []const []const u8, args: []const []const u8) Outcome(void),
        execEnvironment: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, paths: []const []const u8, command: []const []const u8) Outcome(void),
        streamEvents: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, callback: EventCallback) Outcome(void),
    };

    pub fn listSandboxes(self: SbxBackend, allocator: std.mem.Allocator) Outcome([]SandboxInfo) {
        return self.vtable.listSandboxes(self.ctx, allocator);
    }

    pub fn loadNetworkLog(self: SbxBackend, allocator: std.mem.Allocator, sandbox: []const u8) Outcome([]NetworkLogEntry) {
        return self.vtable.loadNetworkLog(self.ctx, allocator, sandbox);
    }

    pub fn listPolicies(self: SbxBackend, allocator: std.mem.Allocator, sandbox: []const u8) Outcome([]PolicyRule) {
        return self.vtable.listPolicies(self.ctx, allocator, sandbox);
    }

    pub fn listApprovals(self: SbxBackend, allocator: std.mem.Allocator) Outcome([]ApprovalRequest) {
        return self.vtable.listApprovals(self.ctx, allocator);
    }

    pub fn respondApproval(self: SbxBackend, allocator: std.mem.Allocator, approval_id: []const u8, option_id: []const u8) Outcome(void) {
        return self.vtable.respondApproval(self.ctx, allocator, approval_id, option_id);
    }

    pub fn listSecrets(self: SbxBackend, allocator: std.mem.Allocator, sandbox: []const u8) Outcome([]SecretEntry) {
        return self.vtable.listSecrets(self.ctx, allocator, sandbox);
    }

    pub fn setSecret(self: SbxBackend, allocator: std.mem.Allocator, service: []const u8, options: SetSecretOptions, secret: ?*secret_buf.DefaultSecretBuffer) Outcome(void) {
        return self.vtable.setSecret(self.ctx, allocator, service, options, secret);
    }

    pub fn removeSecret(self: SbxBackend, allocator: std.mem.Allocator, service: []const u8, sandbox: []const u8) Outcome(void) {
        return self.vtable.removeSecret(self.ctx, allocator, service, sandbox);
    }

    pub fn allowNetwork(self: SbxBackend, allocator: std.mem.Allocator, sandbox: []const u8, host: []const u8) Outcome(void) {
        return self.vtable.allowNetwork(self.ctx, allocator, sandbox, host);
    }

    pub fn denyNetwork(self: SbxBackend, allocator: std.mem.Allocator, sandbox: []const u8, host: []const u8) Outcome(void) {
        return self.vtable.denyNetwork(self.ctx, allocator, sandbox, host);
    }

    pub fn removeNetworkRule(self: SbxBackend, allocator: std.mem.Allocator, sandbox: []const u8, selector: RemoveRuleSelector) Outcome(void) {
        return self.vtable.removeNetworkRule(self.ctx, allocator, sandbox, selector);
    }

    pub fn removeEnvironment(self: SbxBackend, allocator: std.mem.Allocator, paths: []const []const u8) Outcome(void) {
        return self.vtable.removeEnvironment(self.ctx, allocator, paths);
    }

    pub fn runEnvironment(self: SbxBackend, allocator: std.mem.Allocator, paths: []const []const u8, args: []const []const u8) Outcome(void) {
        return self.vtable.runEnvironment(self.ctx, allocator, paths, args);
    }

    pub fn execEnvironment(self: SbxBackend, allocator: std.mem.Allocator, paths: []const []const u8, command: []const []const u8) Outcome(void) {
        return self.vtable.execEnvironment(self.ctx, allocator, paths, command);
    }

    pub fn streamEvents(self: SbxBackend, allocator: std.mem.Allocator, callback: EventCallback) Outcome(void) {
        return self.vtable.streamEvents(self.ctx, allocator, callback);
    }
};

/// Free a slice of parsed items and its backing storage.
pub fn freeItems(comptime T: type, allocator: std.mem.Allocator, items: []T) void {
    for (items) |*item| item.deinit(allocator);
    if (items.len > 0) allocator.free(items);
}

test "SBX-BCK-001.I1 runtime vtable dispatches every backend operation" {
    // @test(SBX-BCK-001.I1#4963f4f3)
    const Stub = struct {
        var sandboxes: [0]SandboxInfo = .{};
        var log_entries: [0]NetworkLogEntry = .{};
        var policies: [0]PolicyRule = .{};
        var approvals: [0]ApprovalRequest = .{};
        var secrets: [0]SecretEntry = .{};
        var calls: usize = 0;
        var last_approval: [32]u8 = @splat(0);
        var last_approval_len: usize = 0;
        var last_option: [32]u8 = @splat(0);
        var last_option_len: usize = 0;
        var last_selector_id: [32]u8 = @splat(0);
        var last_selector_len: usize = 0;

        fn copy(dest: []u8, len: *usize, value: []const u8) void {
            const n = @min(dest.len, value.len);
            @memcpy(dest[0..n], value[0..n]);
            len.* = n;
        }

        fn listSandboxes(_: *anyopaque, _: std.mem.Allocator) Outcome([]SandboxInfo) {
            calls += 1;
            return .{ .ok = sandboxes[0..] };
        }
        fn loadNetworkLog(_: *anyopaque, _: std.mem.Allocator, sandbox: []const u8) Outcome([]NetworkLogEntry) {
            calls += 1;
            _ = sandbox;
            return .{ .ok = log_entries[0..] };
        }
        fn listPolicies(_: *anyopaque, _: std.mem.Allocator, sandbox: []const u8) Outcome([]PolicyRule) {
            calls += 1;
            _ = sandbox;
            return .{ .ok = policies[0..] };
        }
        fn listApprovals(_: *anyopaque, _: std.mem.Allocator) Outcome([]ApprovalRequest) {
            calls += 1;
            return .{ .ok = approvals[0..] };
        }
        fn respondApproval(_: *anyopaque, _: std.mem.Allocator, approval_id: []const u8, option_id: []const u8) Outcome(void) {
            calls += 1;
            copy(&last_approval, &last_approval_len, approval_id);
            copy(&last_option, &last_option_len, option_id);
            return .{ .ok = {} };
        }
        fn listSecrets(_: *anyopaque, _: std.mem.Allocator, sandbox: []const u8) Outcome([]SecretEntry) {
            calls += 1;
            _ = sandbox;
            return .{ .ok = secrets[0..] };
        }
        fn setSecret(_: *anyopaque, _: std.mem.Allocator, service: []const u8, options: SetSecretOptions, secret: ?*secret_buf.DefaultSecretBuffer) Outcome(void) {
            calls += 1;
            _ = service;
            _ = options;
            _ = secret;
            return .{ .ok = {} };
        }
        fn removeSecret(_: *anyopaque, _: std.mem.Allocator, service: []const u8, sandbox: []const u8) Outcome(void) {
            calls += 1;
            _ = service;
            _ = sandbox;
            return .{ .ok = {} };
        }
        fn allowNetwork(_: *anyopaque, _: std.mem.Allocator, sandbox: []const u8, host: []const u8) Outcome(void) {
            calls += 1;
            _ = sandbox;
            _ = host;
            return .{ .ok = {} };
        }
        fn denyNetwork(_: *anyopaque, _: std.mem.Allocator, sandbox: []const u8, host: []const u8) Outcome(void) {
            calls += 1;
            _ = sandbox;
            _ = host;
            return .{ .ok = {} };
        }
        fn removeNetworkRule(_: *anyopaque, _: std.mem.Allocator, sandbox: []const u8, selector: RemoveRuleSelector) Outcome(void) {
            calls += 1;
            _ = sandbox;
            switch (selector) {
                .id => |id| copy(&last_selector_id, &last_selector_len, id),
                .resource => |resource| copy(&last_selector_id, &last_selector_len, resource),
            }
            return .{ .ok = {} };
        }
        fn removeEnvironment(_: *anyopaque, _: std.mem.Allocator, paths: []const []const u8) Outcome(void) {
            calls += 1;
            _ = paths;
            return .{ .ok = {} };
        }
        fn runEnvironment(_: *anyopaque, _: std.mem.Allocator, paths: []const []const u8, args: []const []const u8) Outcome(void) {
            calls += 1;
            _ = paths;
            _ = args;
            return .{ .ok = {} };
        }
        fn execEnvironment(_: *anyopaque, _: std.mem.Allocator, paths: []const []const u8, command: []const []const u8) Outcome(void) {
            calls += 1;
            _ = paths;
            _ = command;
            return .{ .ok = {} };
        }
        fn streamEvents(_: *anyopaque, _: std.mem.Allocator, callback: EventCallback) Outcome(void) {
            calls += 1;
            _ = callback;
            return .{ .ok = {} };
        }

        const vtable = SbxBackend.VTable{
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

    Stub.calls = 0;
    var dummy: u8 = 0;
    const sx = SbxBackend{ .ctx = @ptrCast(&dummy), .vtable = &Stub.vtable };

    switch (sx.listSandboxes(std.testing.allocator)) {
        .ok => |items| try std.testing.expectEqual(@as(usize, 0), items.len),
        .err => return error.TestUnexpectedResult,
    }
    switch (sx.loadNetworkLog(std.testing.allocator, "claude-demo")) {
        .ok => |items| try std.testing.expectEqual(@as(usize, 0), items.len),
        .err => return error.TestUnexpectedResult,
    }
    switch (sx.listPolicies(std.testing.allocator, "claude-demo")) {
        .ok => |items| try std.testing.expectEqual(@as(usize, 0), items.len),
        .err => return error.TestUnexpectedResult,
    }
    switch (sx.listApprovals(std.testing.allocator)) {
        .ok => |items| try std.testing.expectEqual(@as(usize, 0), items.len),
        .err => return error.TestUnexpectedResult,
    }
    switch (sx.respondApproval(std.testing.allocator, "apr-123", "opt-1")) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    switch (sx.listSecrets(std.testing.allocator, "claude-demo")) {
        .ok => |items| try std.testing.expectEqual(@as(usize, 0), items.len),
        .err => return error.TestUnexpectedResult,
    }
    var secret = secret_buf.DefaultSecretBuffer.init();
    defer secret.deinit();
    switch (sx.setSecret(std.testing.allocator, "github", .{ .sandbox = "claude-demo" }, &secret)) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    switch (sx.removeSecret(std.testing.allocator, "github", "claude-demo")) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    switch (sx.allowNetwork(std.testing.allocator, "claude-demo", "api.example.com")) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    switch (sx.denyNetwork(std.testing.allocator, "claude-demo", "ads.example.com")) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    switch (sx.removeNetworkRule(std.testing.allocator, "claude-demo", .{ .id = "rule-42" })) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    switch (sx.removeEnvironment(std.testing.allocator, &.{"."})) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    switch (sx.runEnvironment(std.testing.allocator, &.{"."}, &.{"--resume"})) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    switch (sx.execEnvironment(std.testing.allocator, &.{"."}, &.{ "bash", "-l" })) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }
    const collector = struct {
        fn onEvent(_: ?*anyopaque, _: *const Event) void {}
    }.onEvent;
    switch (sx.streamEvents(std.testing.allocator, .{ .ctx = null, .on_event = collector })) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }

    try std.testing.expectEqual(@as(usize, 15), Stub.calls);
    try std.testing.expectEqualStrings("apr-123", Stub.last_approval[0..Stub.last_approval_len]);
    try std.testing.expectEqualStrings("opt-1", Stub.last_option[0..Stub.last_option_len]);
    try std.testing.expectEqualStrings("rule-42", Stub.last_selector_id[0..Stub.last_selector_len]);
}
