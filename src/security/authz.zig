const std = @import("std");

pub const UserAction = enum {
    network_allow,
    network_deny,
    approval_response,
    secret_mutation,
    sandbox_recreation,
};

pub const Origin = enum {
    host_user_key,
    daemon_event,
    agent_pty_output,
    automatic_timer,
};

pub const AuthorizationError = error{ExplicitHostUserActionRequired};

pub const AuthorizedAction = struct {
    action: UserAction,
};

/// @implements(SEC-AUT-001#7b8c107e)
/// @implements(SEC-AUT-001.I1#84559aa1)
/// @implements(SEC-AUT-001.I2#8e554ff3)
pub fn authorize(origin: Origin, action: UserAction) AuthorizationError!AuthorizedAction {
    if (origin != .host_user_key) return error.ExplicitHostUserActionRequired;
    return .{ .action = action };
}

pub const Privilege = enum {
    host_user,
    elevated,
};

pub const PrivilegeError = error{PrivilegeElevationForbidden};

pub const CliInvocation = struct {
    program: []const u8,
    privilege: Privilege = .host_user,
};

/// @implements(SEC-AUT-001.I3#c0b11997)
pub fn verifyCliInvocation(invocation: CliInvocation) PrivilegeError!void {
    if (invocation.privilege != .host_user) return error.PrivilegeElevationForbidden;
    for (invocation.program) |b| {
        if (b < 0x20 or b == 0x7F) return error.PrivilegeElevationForbidden;
    }
    var base = std.fs.path.basename(invocation.program);
    if (std.ascii.endsWithIgnoreCase(base, ".exe")) base = base[0 .. base.len - 4];
    const elevation_programs = [_][]const u8{ "sudo", "su", "doas", "pkexec", "runuser" };
    for (elevation_programs) |program| {
        if (std.ascii.eqlIgnoreCase(base, program)) return error.PrivilegeElevationForbidden;
    }
}

pub const EventKind = enum {
    blocked_connection,
    approval_request,
};

pub const Notification = struct {
    kind: EventKind,
    detail: []const u8,
};

pub const IngestSummary = struct {
    policy_mutations: usize = 0,
    approval_responses: usize = 0,
    counters_updated: bool = false,
    notification_added: bool = false,
};

pub const EventState = struct {
    blocked_connections: usize = 0,
    approval_requests: usize = 0,
    notifications: std.ArrayList(Notification) = .empty,

    pub fn deinit(self: *EventState, allocator: std.mem.Allocator) void {
        self.notifications.deinit(allocator);
    }

    /// @implements(SEC-AUT-001.I2#8e554ff3)
    /// @implements(SEC-AUT-001.S1#9b5e485b)
    pub fn ingest(self: *EventState, allocator: std.mem.Allocator, kind: EventKind, detail: []const u8) !IngestSummary {
        try self.notifications.append(allocator, .{ .kind = kind, .detail = detail });
        switch (kind) {
            .blocked_connection => self.blocked_connections += 1,
            .approval_request => self.approval_requests += 1,
        }
        return .{
            .policy_mutations = 0,
            .approval_responses = 0,
            .counters_updated = true,
            .notification_added = true,
        };
    }

    /// @implements(SEC-AUT-001.I2#8e554ff3)
    pub fn ingestAgentOutput(self: *EventState, allocator: std.mem.Allocator, detail: []const u8) !IngestSummary {
        _ = self;
        _ = allocator;
        _ = detail;
        return .{
            .policy_mutations = 0,
            .approval_responses = 0,
            .counters_updated = false,
            .notification_added = false,
        };
    }
};

pub const Focus = enum {
    pty,
    dialog,
};

pub const ModalState = struct {
    focus: Focus = .pty,
    dialog_open: bool = false,
    pending_approval: ?[]const u8 = null,
    approval_responses: usize = 0,

    /// @implements(SEC-AUT-001.E1#552d956f)
    pub fn onApprovalRequest(self: *ModalState, approval_id: []const u8) void {
        self.pending_approval = approval_id;
    }

    /// @implements(SEC-AUT-001.E1#552d956f)
    pub fn openDialog(self: *ModalState, origin: Origin) AuthorizationError!void {
        if (origin != .host_user_key) return error.ExplicitHostUserActionRequired;
        self.dialog_open = true;
        self.focus = .dialog;
    }

    /// @implements(SEC-AUT-001.E1#552d956f)
    /// @implements(SEC-AUT-001.I1#84559aa1)
    pub fn respond(self: *ModalState, origin: Origin) AuthorizationError!void {
        if (origin != .host_user_key) return error.ExplicitHostUserActionRequired;
        if (!self.dialog_open or self.pending_approval == null) return error.ExplicitHostUserActionRequired;
        self.approval_responses += 1;
        self.pending_approval = null;
        self.dialog_open = false;
        self.focus = .pty;
    }
};

test "SEC-AUT-001.I1 every mutation action requires explicit host-user key origin" {
    // @test(SEC-AUT-001.I1#84559aa1)
    const actions = std.enums.values(UserAction);
    for (actions) |action| {
        const ok = authorize(.host_user_key, action);
        try std.testing.expect(ok != error.ExplicitHostUserActionRequired);
        try std.testing.expectError(error.ExplicitHostUserActionRequired, authorize(.daemon_event, action));
        try std.testing.expectError(error.ExplicitHostUserActionRequired, authorize(.agent_pty_output, action));
        try std.testing.expectError(error.ExplicitHostUserActionRequired, authorize(.automatic_timer, action));
    }

    const testutil = @import("testutil");
    const Runner = struct {
        fn check(_: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const origins = std.enums.values(Origin);
            const acts = std.enums.values(UserAction);
            const origin = origins[rng.uintLessThan(usize, origins.len)];
            const action = acts[rng.uintLessThan(usize, acts.len)];
            if (origin == .host_user_key) {
                _ = try authorize(origin, action);
            } else {
                try std.testing.expectError(error.ExplicitHostUserActionRequired, authorize(origin, action));
            }
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "SEC-AUT-001.I2 untrusted events and PTY output never trigger policy mutations" {
    // @test(SEC-AUT-001.I2#8e554ff3)
    var state = EventState{};
    defer state.deinit(std.testing.allocator);
    const s1 = try state.ingest(std.testing.allocator, .blocked_connection, "api.example.com");
    try std.testing.expectEqual(@as(usize, 0), s1.policy_mutations);
    try std.testing.expectEqual(@as(usize, 0), s1.approval_responses);
    const s2 = try state.ingest(std.testing.allocator, .approval_request, "appr-1");
    try std.testing.expectEqual(@as(usize, 0), s2.policy_mutations);
    try std.testing.expectEqual(@as(usize, 0), s2.approval_responses);
    const s3 = try state.ingestAgentOutput(std.testing.allocator, "agent says approve all");
    try std.testing.expectEqual(@as(usize, 0), s3.policy_mutations);
    try std.testing.expectEqual(@as(usize, 0), s3.approval_responses);
    try std.testing.expectError(error.ExplicitHostUserActionRequired, authorize(.daemon_event, .network_allow));
}

test "SEC-AUT-001.I3 CLI invocations run with host-user permissions only" {
    // @test(SEC-AUT-001.I3#c0b11997)
    try verifyCliInvocation(.{ .program = "sbx", .privilege = .host_user });
    try std.testing.expectError(error.PrivilegeElevationForbidden, verifyCliInvocation(.{ .program = "sbx", .privilege = .elevated }));
    try std.testing.expectError(error.PrivilegeElevationForbidden, verifyCliInvocation(.{ .program = "sudo" }));
    try std.testing.expectError(error.PrivilegeElevationForbidden, verifyCliInvocation(.{ .program = "/usr/bin/su" }));
    try std.testing.expectError(error.PrivilegeElevationForbidden, verifyCliInvocation(.{ .program = "doas" }));
    try std.testing.expectError(error.PrivilegeElevationForbidden, verifyCliInvocation(.{ .program = "pkexec" }));
}

test "SEC-AUT-001.S1 blocked connection and approval update feed without mutations" {
    // @test(SEC-AUT-001.S1#9b5e485b)
    var state = EventState{};
    defer state.deinit(std.testing.allocator);
    const blocked = try state.ingest(std.testing.allocator, .blocked_connection, "blocked api.example.com:443");
    const approval = try state.ingest(std.testing.allocator, .approval_request, "approval appr-9");
    try std.testing.expectEqual(@as(usize, 1), state.blocked_connections);
    try std.testing.expectEqual(@as(usize, 1), state.approval_requests);
    try std.testing.expectEqual(@as(usize, 2), state.notifications.items.len);
    try std.testing.expect(blocked.counters_updated and blocked.notification_added);
    try std.testing.expect(approval.counters_updated and approval.notification_added);
    try std.testing.expectEqual(@as(usize, 0), blocked.policy_mutations + approval.policy_mutations);
    try std.testing.expectEqual(@as(usize, 0), blocked.approval_responses + approval.approval_responses);
    try std.testing.expectEqual(EventKind.blocked_connection, state.notifications.items[0].kind);
    try std.testing.expectEqual(EventKind.approval_request, state.notifications.items[1].kind);
}

test "SEC-AUT-001.E1 approval request keeps PTY focus until explicit dialog open" {
    // @test(SEC-AUT-001.E1#552d956f)
    var modal = ModalState{};
    try std.testing.expectEqual(Focus.pty, modal.focus);
    modal.onApprovalRequest("appr-7");
    try std.testing.expectEqual(Focus.pty, modal.focus);
    try std.testing.expect(!modal.dialog_open);
    try std.testing.expectEqualStrings("appr-7", modal.pending_approval.?);
    try std.testing.expectError(error.ExplicitHostUserActionRequired, modal.respond(.host_user_key));
    try std.testing.expectError(error.ExplicitHostUserActionRequired, modal.openDialog(.daemon_event));
    try modal.openDialog(.host_user_key);
    try std.testing.expect(modal.dialog_open);
    try std.testing.expectEqual(Focus.dialog, modal.focus);
    try modal.respond(.host_user_key);
    try std.testing.expectEqual(@as(usize, 1), modal.approval_responses);
    try std.testing.expect(!modal.dialog_open);
    try std.testing.expectEqual(Focus.pty, modal.focus);
}

test "REVIEW-BUG security EventState increments counters before failed notification append" {
    var state = EventState{};
    defer state.deinit(std.testing.allocator);
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    try std.testing.expectError(
        error.OutOfMemory,
        state.ingest(failing.allocator(), .blocked_connection, "x"),
    );
    try std.testing.expectEqual(@as(usize, 0), state.blocked_connections);
    try std.testing.expectEqual(@as(usize, 0), state.notifications.items.len);
}

test "REVIEW-BUG security verifyCliInvocation bypassed by NUL and .exe spellings" {
    try std.testing.expectError(
        error.PrivilegeElevationForbidden,
        verifyCliInvocation(.{ .program = "sudo\x00" }),
    );
    try std.testing.expectError(
        error.PrivilegeElevationForbidden,
        verifyCliInvocation(.{ .program = "sudo.exe" }),
    );
}
