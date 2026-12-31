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

pub const PublishedPort = struct {
    host_ip: ?[]u8 = null,
    host_port: ?u16 = null,
    sandbox_port: ?u16 = null,
    protocol: ?[]u8 = null,
    url: ?[]u8 = null,
    name: ?[]u8 = null,

    pub fn deinit(self: *PublishedPort, allocator: std.mem.Allocator) void {
        if (self.host_ip) |value| allocator.free(value);
        if (self.protocol) |value| allocator.free(value);
        if (self.url) |value| allocator.free(value);
        if (self.name) |value| allocator.free(value);
    }
};

pub const SandboxInfo = struct {
    name: []u8,
    id: ?[]u8 = null,
    agent: []u8,
    status: []u8,
    workspace: ?[]u8 = null,
    workspaces: [][]u8 = &.{},
    ports: []PublishedPort = &.{},

    pub fn deinit(self: *SandboxInfo, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        if (self.id) |value| allocator.free(value);
        allocator.free(self.agent);
        allocator.free(self.status);
        if (self.workspace) |workspace| allocator.free(workspace);
        for (self.workspaces) |item| allocator.free(item);
        if (self.workspaces.len > 0) allocator.free(self.workspaces);
        for (self.ports) |*port| port.deinit(allocator);
        if (self.ports.len > 0) allocator.free(self.ports);
    }
};

pub const Decision = enum { allow, deny };

pub const NetworkLogEntry = struct {
    host: []u8,
    decision: Decision,
    sandbox_id: ?[]u8 = null,
    proxy_type: ?[]u8 = null,
    rule: ?[]u8 = null,
    reason: ?[]u8 = null,
    count: u64 = 0,
    first_seen: ?[]u8 = null,
    last_seen: ?[]u8 = null,

    pub fn deinit(self: *NetworkLogEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.host);
        if (self.sandbox_id) |value| allocator.free(value);
        if (self.proxy_type) |value| allocator.free(value);
        if (self.rule) |value| allocator.free(value);
        if (self.reason) |value| allocator.free(value);
        if (self.first_seen) |value| allocator.free(value);
        if (self.last_seen) |value| allocator.free(value);
    }
};

pub const PolicyProvenance = struct {
    created_via: ?[]u8 = null,
    source: ?[]u8 = null,

    pub fn deinit(self: *PolicyProvenance, allocator: std.mem.Allocator) void {
        if (self.created_via) |value| allocator.free(value);
        if (self.source) |value| allocator.free(value);
    }
};

pub const PolicyRule = struct {
    id: ?[]u8 = null,
    policy_id: ?[]u8 = null,
    policy_name: ?[]u8 = null,
    scope: ?[]u8 = null,
    applies_to: ?[]u8 = null,
    resource_type: []u8,
    decision: []u8,
    resources: [][]u8 = &.{},
    origin: ?[]u8 = null,
    layer: ?[]u8 = null,
    status: ?[]u8 = null,
    editable: bool = false,
    sandbox_id: ?[]u8 = null,
    provenance: ?PolicyProvenance = null,

    pub fn deinit(self: *PolicyRule, allocator: std.mem.Allocator) void {
        if (self.id) |value| allocator.free(value);
        if (self.policy_id) |value| allocator.free(value);
        if (self.policy_name) |value| allocator.free(value);
        if (self.scope) |value| allocator.free(value);
        if (self.applies_to) |value| allocator.free(value);
        allocator.free(self.resource_type);
        allocator.free(self.decision);
        for (self.resources) |value| allocator.free(value);
        if (self.resources.len > 0) allocator.free(self.resources);
        if (self.origin) |value| allocator.free(value);
        if (self.layer) |value| allocator.free(value);
        if (self.status) |value| allocator.free(value);
        if (self.sandbox_id) |value| allocator.free(value);
        if (self.provenance) |*value| value.deinit(allocator);
    }
};

pub const ApprovalOption = struct {
    id: []u8,
    label: []u8,

    pub fn deinit(self: *ApprovalOption, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        allocator.free(self.label);
    }
};

pub const ApprovalRequest = struct {
    id: []u8,
    title: []u8,
    detail: ?[]u8 = null,
    sandbox_name: ?[]u8 = null,
    created_at: ?[]u8 = null,
    options: []ApprovalOption,

    pub fn deinit(self: *ApprovalRequest, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        allocator.free(self.title);
        if (self.detail) |value| allocator.free(value);
        if (self.sandbox_name) |value| allocator.free(value);
        if (self.created_at) |value| allocator.free(value);
        for (self.options) |*option| option.deinit(allocator);
        if (self.options.len > 0) allocator.free(self.options);
    }
};

pub const SecretEntry = struct {
    name: []u8,
    kind: []u8,
    scope: ?[]u8 = null,
    type_name: ?[]u8 = null,
    source: ?[]u8 = null,
    refresh: ?[]u8 = null,
    secret_type: ?[]u8 = null,
    created_at: ?[]u8 = null,
    username: ?[]u8 = null,
    hosts: [][]u8 = &.{},
    env: ?[]u8 = null,
    placeholder: ?[]u8 = null,
    targets: [][]u8 = &.{},
    custom: bool = false,

    pub fn deinit(self: *SecretEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        allocator.free(self.kind);
        if (self.scope) |value| allocator.free(value);
        if (self.type_name) |value| allocator.free(value);
        if (self.source) |value| allocator.free(value);
        if (self.refresh) |value| allocator.free(value);
        if (self.secret_type) |value| allocator.free(value);
        if (self.created_at) |value| allocator.free(value);
        if (self.username) |value| allocator.free(value);
        for (self.hosts) |value| allocator.free(value);
        if (self.hosts.len > 0) allocator.free(self.hosts);
        if (self.env) |value| allocator.free(value);
        if (self.placeholder) |value| allocator.free(value);
        for (self.targets) |value| allocator.free(value);
        if (self.targets.len > 0) allocator.free(self.targets);
    }
};

pub const Event = struct {
    event_type: []u8,
    sandbox_name: ?[]u8 = null,
    sandbox_id: ?[]u8 = null,
    id: ?[]u8 = null,
    action: ?[]u8 = null,
    host: ?[]u8 = null,
    message: ?[]u8 = null,
    timestamp: ?[]u8 = null,
    created_at: ?[]u8 = null,
    seq: ?u64 = null,
    count: ?u64 = null,
    port: ?u16 = null,
    protocol: ?[]u8 = null,

    pub fn deinit(self: *Event, allocator: std.mem.Allocator) void {
        allocator.free(self.event_type);
        if (self.sandbox_name) |value| allocator.free(value);
        if (self.sandbox_id) |value| allocator.free(value);
        if (self.id) |value| allocator.free(value);
        if (self.action) |value| allocator.free(value);
        if (self.host) |value| allocator.free(value);
        if (self.message) |value| allocator.free(value);
        if (self.timestamp) |value| allocator.free(value);
        if (self.created_at) |value| allocator.free(value);
        if (self.protocol) |value| allocator.free(value);
    }
};

/// Shared agent skills store listing (`SKL-MGT-001.I1`).
pub const SkillsList = struct {
    store: []u8,
    skills: [][]u8 = &.{},

    pub fn deinit(self: *SkillsList, allocator: std.mem.Allocator) void {
        if (self.store.len > 0) allocator.free(self.store);
        for (self.skills) |item| allocator.free(item);
        if (self.skills.len > 0) allocator.free(self.skills);
        self.* = undefined;
    }
};

/// Governance policy profile name from `sbx policy profile ls --json`.
pub const PolicyProfile = struct {
    name: []u8,

    pub fn deinit(self: *PolicyProfile, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
    }
};

pub const SkillsAddOptions = struct {
    repository: []const u8,
    skills: []const []const u8 = &.{},
    force: bool = false,
};

pub const SkillsImportOptions = struct {
    dry_run: bool = false,
    force: bool = false,
};

/// Raw `/proc/stat` aggregate CPU counters + `/proc/meminfo` values captured
/// via `sbx exec --no-input <sandbox> head -n 3 /proc/stat /proc/meminfo`.
pub const VmProcSample = struct {
    cpu_total: u64 = 0,
    cpu_idle: u64 = 0,
    mem_total_kb: u64 = 0,
    mem_available_kb: u64 = 0,
};

/// Derived VM telemetry consumed by the status bar (`TUI-BAR-001.I6`).
pub const VmMetrics = struct {
    cpu_percent: f32 = 0,
    mem_used_kb: u64 = 0,
    mem_available_kb: u64 = 0,
    mem_total_kb: u64 = 0,
    mem_used_bytes: u64 = 0,
    mem_total_bytes: u64 = 0,
};

/// Compute CPU percentage from a `/proc/stat` delta and memory usage from
/// `/proc/meminfo`. Counters that reset or stay flat yield 0%.
pub fn computeVmMetrics(prev: VmProcSample, curr: VmProcSample) VmMetrics {
    const delta_total = curr.cpu_total -| prev.cpu_total;
    const delta_idle = curr.cpu_idle -| prev.cpu_idle;
    const busy = delta_total -| delta_idle;
    const cpu_percent: f32 = if (delta_total == 0 or delta_idle > delta_total)
        0
    else
        @as(f32, @floatFromInt(busy)) * 100.0 / @as(f32, @floatFromInt(delta_total));

    const mem_total_kb = curr.mem_total_kb;
    const mem_available_kb = @min(curr.mem_available_kb, mem_total_kb);
    const mem_used_kb = mem_total_kb -| mem_available_kb;
    return .{
        .cpu_percent = cpu_percent,
        .mem_used_kb = mem_used_kb,
        .mem_available_kb = mem_available_kb,
        .mem_total_kb = mem_total_kb,
        .mem_used_bytes = mem_used_kb *| 1024,
        .mem_total_bytes = mem_total_kb *| 1024,
    };
}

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
/// @implements(SBX-BCK-001#321f4611)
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
        /// Optional `--name <name>` variant for `sbx env rm`; legacy callers and
        /// vtable stubs may omit it and keep using `removeEnvironment`.
        removeEnvironmentNamed: ?*const fn (ctx: *anyopaque, allocator: std.mem.Allocator, paths: []const []const u8, name: ?[]const u8) Outcome(void) = null,
        /// Optional `--name <name>` variant for `sbx env run`.
        runEnvironmentNamed: ?*const fn (ctx: *anyopaque, allocator: std.mem.Allocator, paths: []const []const u8, args: []const []const u8, name: ?[]const u8) Outcome(void) = null,
        /// Skills store and telemetry operations (`SBX-BCK-001.I4`, `I9`).
        listSkills: ?*const fn (ctx: *anyopaque, allocator: std.mem.Allocator) Outcome(SkillsList) = null,
        addSkills: ?*const fn (ctx: *anyopaque, allocator: std.mem.Allocator, options: SkillsAddOptions) Outcome(void) = null,
        importSkills: ?*const fn (ctx: *anyopaque, allocator: std.mem.Allocator, options: SkillsImportOptions) Outcome([]u8) = null,
        updateSkills: ?*const fn (ctx: *anyopaque, allocator: std.mem.Allocator, skill: ?[]const u8) Outcome(void) = null,
        removeSkill: ?*const fn (ctx: *anyopaque, allocator: std.mem.Allocator, skill: []const u8) Outcome(void) = null,
        listPolicyProfiles: ?*const fn (ctx: *anyopaque, allocator: std.mem.Allocator) Outcome([]PolicyProfile) = null,
        fetchVmStats: ?*const fn (ctx: *anyopaque, allocator: std.mem.Allocator, sandbox: []const u8) Outcome(VmProcSample) = null,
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

    /// `sbx env rm --no-input --force [--name <name>] <paths...>` (`FLD-REC-001.I7`).
    pub fn removeEnvironmentNamed(self: SbxBackend, allocator: std.mem.Allocator, paths: []const []const u8, name: ?[]const u8) Outcome(void) {
        if (self.vtable.removeEnvironmentNamed) |func| {
            return func(self.ctx, allocator, paths, name);
        }
        if (name != null) return .{ .err = .{ .kind = .invalid_argument } };
        return self.vtable.removeEnvironment(self.ctx, allocator, paths);
    }

    pub fn runEnvironment(self: SbxBackend, allocator: std.mem.Allocator, paths: []const []const u8, args: []const []const u8) Outcome(void) {
        return self.vtable.runEnvironment(self.ctx, allocator, paths, args);
    }

    /// `sbx env run [--name <name>] <paths...> [-- <args...>]` (`FLD-REC-001.I7`).
    pub fn runEnvironmentNamed(self: SbxBackend, allocator: std.mem.Allocator, paths: []const []const u8, args: []const []const u8, name: ?[]const u8) Outcome(void) {
        if (self.vtable.runEnvironmentNamed) |func| {
            return func(self.ctx, allocator, paths, args, name);
        }
        if (name != null) return .{ .err = .{ .kind = .invalid_argument } };
        return self.vtable.runEnvironment(self.ctx, allocator, paths, args);
    }

    pub fn execEnvironment(self: SbxBackend, allocator: std.mem.Allocator, paths: []const []const u8, command: []const []const u8) Outcome(void) {
        return self.vtable.execEnvironment(self.ctx, allocator, paths, command);
    }

    pub fn streamEvents(self: SbxBackend, allocator: std.mem.Allocator, callback: EventCallback) Outcome(void) {
        return self.vtable.streamEvents(self.ctx, allocator, callback);
    }

    fn unsupported(comptime T: type) Outcome(T) {
        return .{ .err = .{ .kind = .invalid_argument } };
    }

    pub fn listSkills(self: SbxBackend, allocator: std.mem.Allocator) Outcome(SkillsList) {
        const func = self.vtable.listSkills orelse return unsupported(SkillsList);
        return func(self.ctx, allocator);
    }

    pub fn addSkills(self: SbxBackend, allocator: std.mem.Allocator, options: SkillsAddOptions) Outcome(void) {
        const func = self.vtable.addSkills orelse return unsupported(void);
        return func(self.ctx, allocator, options);
    }

    pub fn importSkills(self: SbxBackend, allocator: std.mem.Allocator, options: SkillsImportOptions) Outcome([]u8) {
        const func = self.vtable.importSkills orelse return unsupported([]u8);
        return func(self.ctx, allocator, options);
    }

    pub fn updateSkills(self: SbxBackend, allocator: std.mem.Allocator, skill: ?[]const u8) Outcome(void) {
        const func = self.vtable.updateSkills orelse return unsupported(void);
        return func(self.ctx, allocator, skill);
    }

    pub fn removeSkill(self: SbxBackend, allocator: std.mem.Allocator, skill: []const u8) Outcome(void) {
        const func = self.vtable.removeSkill orelse return unsupported(void);
        return func(self.ctx, allocator, skill);
    }

    pub fn listPolicyProfiles(self: SbxBackend, allocator: std.mem.Allocator) Outcome([]PolicyProfile) {
        const func = self.vtable.listPolicyProfiles orelse return unsupported([]PolicyProfile);
        return func(self.ctx, allocator);
    }

    pub fn fetchVmStats(self: SbxBackend, allocator: std.mem.Allocator, sandbox: []const u8) Outcome(VmProcSample) {
        const func = self.vtable.fetchVmStats orelse return unsupported(VmProcSample);
        return func(self.ctx, allocator, sandbox);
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
