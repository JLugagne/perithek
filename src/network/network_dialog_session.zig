const std = @import("std");
const security = @import("security");
const sandbox = @import("sandbox");
const tui = @import("tui");
const vaxis = @import("vaxis");
const policy = @import("policy.zig");
const approvals = @import("approvals.zig");
const notifications = @import("notifications.zig");
const notifs_dialog = @import("notifs_dialog.zig");
const state = @import("network_dialog_state.zig");
const renderer_mod = @import("network_dialog_renderer.zig");
const Section = state.Section;
const ConnectionFilter = state.ConnectionFilter;
const Layer = state.Layer;
const ConfirmKind = state.ConfirmKind;
const Key = state.Key;
const Error = state.Error;
const RequestOutcome = state.RequestOutcome;
const scrollStart = state.scrollStart;
const decisionWord = state.decisionWord;
const filterWord = state.filterWord;
const scopeWord = state.scopeWord;
const validationMessage = state.validationMessage;
const NetworkDialog = state.NetworkDialog;
const NetworkDialogRenderer = renderer_mod.NetworkDialogRenderer;

// ---------------------------------------------------------------------------
// Live session DialogProvider wiring (NET-IN-001, NET-POL-001)
// ---------------------------------------------------------------------------

pub const NetworkSnapshot = struct {
    connections: ?[]sandbox.backend.NetworkLogEntry = null,
    rules: ?[]sandbox.backend.PolicyRule = null,
    approvals: ?[]sandbox.backend.ApprovalRequest = null,
    first_error: ?[]u8 = null,

    pub fn deinit(self: *NetworkSnapshot, allocator: std.mem.Allocator) void {
        if (self.connections) |items| sandbox.backend.freeItems(sandbox.backend.NetworkLogEntry, allocator, items);
        if (self.rules) |items| sandbox.backend.freeItems(sandbox.backend.PolicyRule, allocator, items);
        if (self.approvals) |items| sandbox.backend.freeItems(sandbox.backend.ApprovalRequest, allocator, items);
        if (self.first_error) |msg| allocator.free(msg);
        self.* = .{};
    }

    pub fn recordBackendError(self: *NetworkSnapshot, allocator: std.mem.Allocator, prefix: []const u8, be: *const sandbox.backend.BackendError) void {
        if (self.first_error != null) return;
        const stderr = be.sanitizedStderr();
        self.first_error = if (stderr.len > 0)
            std.fmt.allocPrint(allocator, "{s}: {s}: {s}", .{ prefix, be.summary(), stderr }) catch null
        else
            std.fmt.allocPrint(allocator, "{s}: {s}", .{ prefix, be.summary() }) catch null;
    }
};

pub fn fetchNetworkSnapshot(
    allocator: std.mem.Allocator,
    backend: sandbox.backend.SbxBackend,
    sandbox_name: []const u8,
    progress: ?*tui.loader.Progress,
    verb: []const u8,
) NetworkSnapshot {
    var snap = NetworkSnapshot{};
    if (progress) |p| p.setFmt("{s} connections...", .{verb});
    switch (backend.loadNetworkLog(allocator, sandbox_name)) {
        .ok => |items| snap.connections = items,
        .err => |be_val| {
            var be = be_val;
            defer be.deinit(allocator);
            snap.recordBackendError(allocator, "policy log failed", &be);
        },
    }
    if (progress) |p| p.setFmt("{s} active rules...", .{verb});
    switch (backend.listPolicies(allocator, sandbox_name)) {
        .ok => |items| snap.rules = items,
        .err => |be_val| {
            var be = be_val;
            defer be.deinit(allocator);
            snap.recordBackendError(allocator, "policy ls failed", &be);
        },
    }
    if (progress) |p| p.setFmt("{s} open approvals...", .{verb});
    switch (backend.listApprovals(allocator)) {
        .ok => |items| snap.approvals = items,
        .err => |be_val| {
            var be = be_val;
            defer be.deinit(allocator);
            snap.recordBackendError(allocator, "approval list failed", &be);
        },
    }
    return snap;
}

pub const NetworkJob = struct {
    allocator: std.mem.Allocator,
    backend: sandbox.backend.SbxBackend,
    sandbox_name: []u8,
    progress: tui.loader.Progress = .{},
    done: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,
    detached: bool = false,
    task: Task,
    result: Result = .none,

    const HostTarget = struct {
        host: []u8,
        known_opposite: bool = false,
    };

    const Task = union(enum) {
        refresh,
        apply_hosts: struct {
            targets: []HostTarget,
            decision: sandbox.backend.Decision,
            is_batch: bool,
            from_manual: bool,
        },
        resolve_conflict: struct {
            host: []u8,
            decision: sandbox.backend.Decision,
            targets: []policy.ConflictRemovalTarget,
        },
        remove_rule: struct {
            rule_id: []u8,
        },
        respond_approvals: approvals.RespondPlan,

        pub fn deinit(self: *Task, allocator: std.mem.Allocator) void {
            switch (self.*) {
                .refresh => {},
                .apply_hosts => |*t| {
                    for (t.targets) |item| allocator.free(item.host);
                    allocator.free(t.targets);
                },
                .resolve_conflict => |*t| {
                    allocator.free(t.host);
                    for (t.targets) |item| item.deinit(allocator);
                    allocator.free(t.targets);
                },
                .remove_rule => |*t| allocator.free(t.rule_id),
                .respond_approvals => |*plan| plan.deinit(allocator),
            }
            self.* = .refresh;
        }
    };

    const Result = union(enum) {
        none,
        refresh: NetworkSnapshot,
        hosts_done: struct {
            decision: sandbox.backend.Decision,
            is_batch: bool,
            from_manual: bool,
            total: usize,
            succeeded_hosts: std.ArrayListUnmanaged([]u8) = .empty,
            failed: usize = 0,
            first_detail: ?[]u8 = null,
            snapshot: ?NetworkSnapshot = null,
        },
        hosts_conflict: struct {
            host: []u8,
            decision: sandbox.backend.Decision,
            succeeded_hosts: std.ArrayListUnmanaged([]u8) = .empty,
            conflict_message: ?[]u8 = null,
            refreshed_rules: ?[]sandbox.backend.PolicyRule = null,
            refreshed_snapshot: ?NetworkSnapshot = null,
            policy_ls_error: ?[]u8 = null,
        },
        conflict_resolved: struct {
            host: []u8,
            decision: sandbox.backend.Decision,
            err: ?policy.Error = null,
            backend_message: ?[]u8 = null,
            snapshot: ?NetworkSnapshot = null,
        },
        rule_removed: struct {
            err: ?policy.Error = null,
            backend_message: ?[]u8 = null,
            snapshot: ?NetworkSnapshot = null,
        },
        approvals_responded: approvals.RespondResult,

        pub fn deinit(self: *Result, allocator: std.mem.Allocator) void {
            switch (self.*) {
                .none => {},
                .refresh => |*snap| snap.deinit(allocator),
                .hosts_done => |*r| {
                    for (r.succeeded_hosts.items) |h| allocator.free(h);
                    r.succeeded_hosts.deinit(allocator);
                    if (r.first_detail) |d| allocator.free(d);
                    if (r.snapshot) |*s| s.deinit(allocator);
                },
                .hosts_conflict => |*r| {
                    allocator.free(r.host);
                    for (r.succeeded_hosts.items) |h| allocator.free(h);
                    r.succeeded_hosts.deinit(allocator);
                    if (r.conflict_message) |m| allocator.free(m);
                    if (r.refreshed_rules) |items| sandbox.backend.freeItems(sandbox.backend.PolicyRule, allocator, items);
                    if (r.refreshed_snapshot) |*s| s.deinit(allocator);
                    if (r.policy_ls_error) |e| allocator.free(e);
                },
                .conflict_resolved => |*r| {
                    allocator.free(r.host);
                    if (r.backend_message) |m| allocator.free(m);
                    if (r.snapshot) |*s| s.deinit(allocator);
                },
                .rule_removed => |*r| {
                    if (r.backend_message) |m| allocator.free(m);
                    if (r.snapshot) |*s| s.deinit(allocator);
                },
                .approvals_responded => |*r| r.deinit(allocator),
            }
            self.* = .none;
        }
    };

    pub fn deinit(self: *NetworkJob) void {
        if (self.thread) |thread| {
            thread.join();
            self.thread = null;
        }
        self.task.deinit(self.allocator);
        self.result.deinit(self.allocator);
        self.allocator.free(self.sandbox_name);
        self.allocator.destroy(self);
    }

    pub fn start(self: *NetworkJob) void {
        self.thread = std.Thread.spawn(.{}, workerEntry, .{self}) catch {
            // Fallback: run inline if thread spawning fails.
            workerEntry(self);
            return;
        };
    }

    pub fn workerEntry(self: *NetworkJob) void {
        defer self.done.store(true, .release);
        switch (self.task) {
            .refresh => {
                self.result = .{ .refresh = fetchNetworkSnapshot(
                    self.allocator,
                    self.backend,
                    self.sandbox_name,
                    &self.progress,
                    "Loading",
                ) };
            },
            .apply_hosts => |*t| self.runApplyHosts(t.targets, t.decision, t.is_batch, t.from_manual),
            .resolve_conflict => |*t| self.runResolveConflict(t.host, t.decision, t.targets),
            .remove_rule => |*t| self.runRemoveRule(t.rule_id),
            .respond_approvals => |*plan| {
                self.result = .{ .approvals_responded = approvals.executeRespondPlan(
                    self.allocator,
                    self.backend,
                    plan,
                    &self.progress,
                ) };
            },
        }
    }

    pub fn runApplyHosts(
        self: *NetworkJob,
        targets: []const HostTarget,
        decision: sandbox.backend.Decision,
        is_batch: bool,
        from_manual: bool,
    ) void {
        const verb: []const u8 = if (decision == .allow) "Allowing" else "Denying";
        var succeeded_hosts: std.ArrayListUnmanaged([]u8) = .empty;
        var failed: usize = 0;
        var first_detail: ?[]u8 = null;

        for (targets, 0..) |target, idx| {
            security.input.validateHostname(target.host) catch |err| {
                failed += 1;
                if (first_detail == null) first_detail = self.allocator.dupe(u8, validationMessage(err)) catch null;
                continue;
            };
            if (target.known_opposite) {
                self.progress.setFmt("Checking conflicting rules for {s}...", .{target.host});
                var snap = fetchNetworkSnapshot(self.allocator, self.backend, self.sandbox_name, &self.progress, "Refreshing");
                var still_opposite = true;
                if (snap.rules) |rules| {
                    if (policy.findOppositeSandboxRules(self.allocator, rules, self.sandbox_name, target.host, decision)) |opp| {
                        still_opposite = opp.len > 0;
                        self.allocator.free(opp);
                    } else |_| {}
                }
                if (still_opposite) {
                    const host_copy = self.allocator.dupe(u8, target.host) catch {
                        snap.deinit(self.allocator);
                        break;
                    };
                    self.result = .{ .hosts_conflict = .{
                        .host = host_copy,
                        .decision = decision,
                        .succeeded_hosts = succeeded_hosts,
                        .refreshed_snapshot = snap,
                    } };
                    if (first_detail) |d| self.allocator.free(d);
                    return;
                }
                snap.deinit(self.allocator);
            }

            if (targets.len > 1) {
                self.progress.setFmt("{s} {d}/{d}: {s}...", .{ verb, idx + 1, targets.len, target.host });
            } else {
                self.progress.setFmt("{s} {s}...", .{ verb, target.host });
            }

            var backend_message: ?[]u8 = null;
            const res = if (decision == .allow)
                policy.allowHostWithMessage(self.allocator, self.backend, self.sandbox_name, target.host, .host_user_key, &backend_message)
            else
                policy.denyHostWithMessage(self.allocator, self.backend, self.sandbox_name, target.host, .host_user_key, &backend_message);
            if (res) |_| {
                if (backend_message) |m| self.allocator.free(m);
                const copy = self.allocator.dupe(u8, target.host) catch null;
                if (copy) |c| succeeded_hosts.append(self.allocator, c) catch self.allocator.free(c);
            } else |err| switch (err) {
                error.Conflict => {
                    self.progress.setFmt("Checking conflicting rules for {s}...", .{target.host});
                    var snap: ?NetworkSnapshot = null;
                    if (succeeded_hosts.items.len > 0) {
                        snap = fetchNetworkSnapshot(self.allocator, self.backend, self.sandbox_name, &self.progress, "Refreshing");
                    }
                    var refreshed_rules: ?[]sandbox.backend.PolicyRule = null;
                    var policy_ls_error: ?[]u8 = null;
                    switch (self.backend.listPolicies(self.allocator, self.sandbox_name)) {
                        .ok => |items| refreshed_rules = items,
                        .err => |be_val| {
                            var be = be_val;
                            defer be.deinit(self.allocator);
                            const stderr = be.sanitizedStderr();
                            policy_ls_error = if (stderr.len > 0)
                                std.fmt.allocPrint(self.allocator, "policy ls failed: {s}: {s}", .{ be.summary(), stderr }) catch null
                            else
                                std.fmt.allocPrint(self.allocator, "policy ls failed: {s}", .{be.summary()}) catch null;
                        },
                    }
                    const host_copy = self.allocator.dupe(u8, target.host) catch {
                        if (backend_message) |m| self.allocator.free(m);
                        if (refreshed_rules) |items| sandbox.backend.freeItems(sandbox.backend.PolicyRule, self.allocator, items);
                        if (snap) |*s| s.deinit(self.allocator);
                        if (policy_ls_error) |e| self.allocator.free(e);
                        break;
                    };
                    if (first_detail) |d| self.allocator.free(d);
                    self.result = .{ .hosts_conflict = .{
                        .host = host_copy,
                        .decision = decision,
                        .succeeded_hosts = succeeded_hosts,
                        .conflict_message = backend_message,
                        .refreshed_rules = refreshed_rules,
                        .refreshed_snapshot = snap,
                        .policy_ls_error = policy_ls_error,
                    } };
                    return;
                },
                else => {
                    failed += 1;
                    if (first_detail == null) {
                        first_detail = if (backend_message) |message|
                            std.fmt.allocPrint(self.allocator, "backend operation failed: {s}", .{message}) catch null
                        else
                            self.allocator.dupe(u8, if (err == error.BackendFailed) "backend operation failed" else validationMessage(err)) catch null;
                    }
                    if (backend_message) |m| self.allocator.free(m);
                },
            }
        }

        const snap: ?NetworkSnapshot = if (succeeded_hosts.items.len > 0)
            fetchNetworkSnapshot(self.allocator, self.backend, self.sandbox_name, &self.progress, "Refreshing")
        else
            null;
        self.result = .{ .hosts_done = .{
            .decision = decision,
            .is_batch = is_batch,
            .from_manual = from_manual,
            .total = targets.len,
            .succeeded_hosts = succeeded_hosts,
            .failed = failed,
            .first_detail = first_detail,
            .snapshot = snap,
        } };
    }

    pub fn runResolveConflict(
        self: *NetworkJob,
        host: []const u8,
        decision: sandbox.backend.Decision,
        targets: []const policy.ConflictRemovalTarget,
    ) void {
        var backend_message: ?[]u8 = null;
        const host_copy = self.allocator.dupe(u8, host) catch return;
        const res = policy.resolveConflictTargetsWithProgress(
            self.allocator,
            self.backend,
            self.sandbox_name,
            host,
            decision,
            targets,
            .host_user_key,
            &backend_message,
            &self.progress,
        );
        if (res) |_| {
            const snap = fetchNetworkSnapshot(self.allocator, self.backend, self.sandbox_name, &self.progress, "Refreshing");
            self.result = .{ .conflict_resolved = .{
                .host = host_copy,
                .decision = decision,
                .backend_message = backend_message,
                .snapshot = snap,
            } };
        } else |err| {
            self.result = .{ .conflict_resolved = .{
                .host = host_copy,
                .decision = decision,
                .err = err,
                .backend_message = backend_message,
            } };
        }
    }

    pub fn runRemoveRule(self: *NetworkJob, rule_id: []const u8) void {
        self.progress.setFmt("Removing rule {s}...", .{rule_id});
        var backend_message: ?[]u8 = null;
        const res = policy.removeRuleByIdWithMessage(
            self.allocator,
            self.backend,
            self.sandbox_name,
            rule_id,
            .host_user_key,
            &backend_message,
        );
        if (res) |_| {
            const snap = fetchNetworkSnapshot(self.allocator, self.backend, self.sandbox_name, &self.progress, "Refreshing");
            self.result = .{ .rule_removed = .{
                .backend_message = backend_message,
                .snapshot = snap,
            } };
        } else |err| {
            self.result = .{ .rule_removed = .{
                .err = err,
                .backend_message = backend_message,
            } };
        }
    }
};

pub const ApprovalsJob = struct {
    allocator: std.mem.Allocator,
    backend: sandbox.backend.SbxBackend,
    sandbox_name: []u8,
    progress: tui.loader.Progress = .{},
    done: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,
    detached: bool = false,
    task: Task,
    result: Result = .none,

    const Task = union(enum) {
        load_approvals,
        respond_approvals: approvals.RespondPlan,
        quick_allow: []u8,
        confirm_quick_allow: struct {
            host: []u8,
            targets: []policy.ConflictRemovalTarget,
        },

        pub fn deinit(self: *Task, allocator: std.mem.Allocator) void {
            switch (self.*) {
                .load_approvals => {},
                .respond_approvals => |*plan| plan.deinit(allocator),
                .quick_allow => |host| allocator.free(host),
                .confirm_quick_allow => |*t| {
                    allocator.free(t.host);
                    for (t.targets) |item| item.deinit(allocator);
                    allocator.free(t.targets);
                },
            }
            self.* = .load_approvals;
        }
    };

    const Result = union(enum) {
        none,
        approvals_loaded: struct {
            items: ?[]sandbox.backend.ApprovalRequest = null,
            err_msg: ?[]u8 = null,
        },
        approvals_responded: approvals.RespondResult,
        quick_allowed: []u8,
        quick_conflict: struct {
            host: []u8,
            policies: []sandbox.backend.PolicyRule,
            fallback_resource: bool,
        },
        quick_error: []u8,

        pub fn deinit(self: *Result, allocator: std.mem.Allocator) void {
            switch (self.*) {
                .none => {},
                .approvals_loaded => |*r| {
                    if (r.items) |items| sandbox.backend.freeItems(sandbox.backend.ApprovalRequest, allocator, items);
                    if (r.err_msg) |m| allocator.free(m);
                },
                .approvals_responded => |*r| r.deinit(allocator),
                .quick_allowed => |host| allocator.free(host),
                .quick_conflict => |*r| {
                    allocator.free(r.host);
                    sandbox.backend.freeItems(sandbox.backend.PolicyRule, allocator, r.policies);
                },
                .quick_error => |msg| allocator.free(msg),
            }
            self.* = .none;
        }
    };

    pub fn deinit(self: *ApprovalsJob) void {
        if (self.thread) |thread| {
            thread.join();
            self.thread = null;
        }
        self.task.deinit(self.allocator);
        self.result.deinit(self.allocator);
        self.allocator.free(self.sandbox_name);
        self.allocator.destroy(self);
    }

    pub fn start(self: *ApprovalsJob) void {
        self.thread = std.Thread.spawn(.{}, workerEntry, .{self}) catch {
            workerEntry(self);
            return;
        };
    }

    pub fn workerEntry(self: *ApprovalsJob) void {
        defer self.done.store(true, .release);
        switch (self.task) {
            .load_approvals => {
                self.progress.set("Loading open approvals...");
                switch (self.backend.listApprovals(self.allocator)) {
                    .ok => |items| self.result = .{ .approvals_loaded = .{ .items = items } },
                    .err => |be_val| {
                        var be = be_val;
                        defer be.deinit(self.allocator);
                        const stderr = be.sanitizedStderr();
                        const msg = if (stderr.len > 0)
                            std.fmt.allocPrint(self.allocator, "approval list failed: {s}: {s}", .{ be.summary(), stderr }) catch null
                        else
                            std.fmt.allocPrint(self.allocator, "approval list failed: {s}", .{be.summary()}) catch null;
                        self.result = .{ .approvals_loaded = .{ .err_msg = msg } };
                    },
                }
            },
            .respond_approvals => |*plan| {
                self.result = .{ .approvals_responded = approvals.executeRespondPlan(
                    self.allocator,
                    self.backend,
                    plan,
                    &self.progress,
                ) };
            },
            .quick_allow => |host| self.runQuickAllow(host),
            .confirm_quick_allow => |*t| self.runConfirmQuick(t.host, t.targets),
        }
    }

    pub fn runQuickAllow(self: *ApprovalsJob, host: []const u8) void {
        self.progress.setFmt("Checking rules for {s}...", .{host});
        const policies = switch (self.backend.listPolicies(self.allocator, self.sandbox_name)) {
            .ok => |items| items,
            .err => |be_val| {
                var be = be_val;
                defer be.deinit(self.allocator);
                const msg = std.fmt.allocPrint(self.allocator, "policy ls failed: {s}", .{be.summary()}) catch return;
                self.result = .{ .quick_error = msg };
                return;
            },
        };
        const opposite = policy.findOppositeSandboxRules(self.allocator, policies, self.sandbox_name, host, .allow) catch {
            sandbox.backend.freeItems(sandbox.backend.PolicyRule, self.allocator, policies);
            return;
        };
        const has_opposite = opposite.len > 0;
        self.allocator.free(opposite);
        if (has_opposite) {
            const host_copy = self.allocator.dupe(u8, host) catch {
                sandbox.backend.freeItems(sandbox.backend.PolicyRule, self.allocator, policies);
                return;
            };
            self.result = .{ .quick_conflict = .{
                .host = host_copy,
                .policies = policies,
                .fallback_resource = false,
            } };
            return;
        }
        sandbox.backend.freeItems(sandbox.backend.PolicyRule, self.allocator, policies);

        self.progress.setFmt("Allowing {s}...", .{host});
        var backend_message: ?[]u8 = null;
        defer if (backend_message) |m| self.allocator.free(m);
        if (policy.allowHostWithMessage(self.allocator, self.backend, self.sandbox_name, host, .host_user_key, &backend_message)) |_| {
            self.progress.set("Refreshing active rules...");
            switch (self.backend.listPolicies(self.allocator, self.sandbox_name)) {
                .ok => |items| sandbox.backend.freeItems(sandbox.backend.PolicyRule, self.allocator, items),
                .err => |be_val| {
                    var be = be_val;
                    be.deinit(self.allocator);
                },
            }
            const host_copy = self.allocator.dupe(u8, host) catch return;
            self.result = .{ .quick_allowed = host_copy };
        } else |err| switch (err) {
            error.Conflict => {
                self.progress.setFmt("Checking conflicting rules for {s}...", .{host});
                const fresh = switch (self.backend.listPolicies(self.allocator, self.sandbox_name)) {
                    .ok => |items| items,
                    .err => |be_val| {
                        var be = be_val;
                        defer be.deinit(self.allocator);
                        const msg = std.fmt.allocPrint(self.allocator, "policy ls failed: {s}", .{be.summary()}) catch return;
                        self.result = .{ .quick_error = msg };
                        return;
                    },
                };
                const fresh_opp = policy.findOppositeSandboxRules(self.allocator, fresh, self.sandbox_name, host, .allow) catch {
                    sandbox.backend.freeItems(sandbox.backend.PolicyRule, self.allocator, fresh);
                    return;
                };
                const fallback = fresh_opp.len == 0;
                self.allocator.free(fresh_opp);
                const host_copy = self.allocator.dupe(u8, host) catch {
                    sandbox.backend.freeItems(sandbox.backend.PolicyRule, self.allocator, fresh);
                    return;
                };
                self.result = .{ .quick_conflict = .{
                    .host = host_copy,
                    .policies = fresh,
                    .fallback_resource = fallback,
                } };
            },
            else => {
                const msg = if (backend_message) |text|
                    std.fmt.allocPrint(self.allocator, "policy allow failed: {s}", .{text}) catch return
                else
                    self.allocator.dupe(u8, "policy allow failed") catch return;
                self.result = .{ .quick_error = msg };
            },
        }
    }

    pub fn runConfirmQuick(self: *ApprovalsJob, host: []const u8, targets: []const policy.ConflictRemovalTarget) void {
        var backend_message: ?[]u8 = null;
        defer if (backend_message) |m| self.allocator.free(m);
        const res = policy.resolveConflictTargetsWithProgress(
            self.allocator,
            self.backend,
            self.sandbox_name,
            host,
            .allow,
            targets,
            .host_user_key,
            &backend_message,
            &self.progress,
        );
        if (res) |_| {
            self.progress.set("Refreshing active rules...");
            switch (self.backend.listPolicies(self.allocator, self.sandbox_name)) {
                .ok => |items| sandbox.backend.freeItems(sandbox.backend.PolicyRule, self.allocator, items),
                .err => |be_val| {
                    var be = be_val;
                    be.deinit(self.allocator);
                },
            }
            const host_copy = self.allocator.dupe(u8, host) catch return;
            self.result = .{ .quick_allowed = host_copy };
        } else |err| {
            const msg = if (backend_message) |text|
                std.fmt.allocPrint(self.allocator, "conflict resolution failed: {s}", .{text}) catch return
            else
                std.fmt.allocPrint(self.allocator, "conflict resolution failed: {s}", .{@errorName(err)}) catch return;
            self.result = .{ .quick_error = msg };
        }
    }
};

/// Session-scoped dialog controller implementing the `tui.session.DialogProvider`
/// vtable for the Approvals and Network modals.
/// @implements(NET-IN-001#94a69b9d)
/// @implements(NET-APR-002#9553f18d)
/// @implements(NET-POL-001.I7#f2e474de)
pub const SessionDialogs = struct {
    allocator: ?std.mem.Allocator = null,
    notifs: ?notifs_dialog.NotifsDialog = null,
    notifs_renderer: ?notifs_dialog.NotifsDialogRenderer = null,
    network: ?NetworkDialog = null,
    network_renderer: ?NetworkDialogRenderer = null,
    active_host: ?*tui.session.DialogHost = null,
    pending_quick_host: ?[]u8 = null,
    quick_policies: []sandbox.backend.PolicyRule = &.{},
    quick_opposite: std.ArrayListUnmanaged(*const sandbox.backend.PolicyRule) = .empty,
    quick_fallback_resource: bool = false,
    quick_arena: ?std.heap.ArenaAllocator = null,
    network_job: ?*NetworkJob = null,
    approvals_job: ?*ApprovalsJob = null,
    open_dialog: ?tui.focus.DialogKind = null,
    last_approval_epoch: u64 = 0,
    last_network_generation: u64 = 0,

    /// Construct a controller with no active dialogs.
    pub fn init() SessionDialogs {
        return .{};
    }

    /// Join and destroy any in-flight background worker threads cleanly.
    pub fn shutdown(self: *SessionDialogs) void {
        if (self.network_job) |job| {
            job.deinit();
            self.network_job = null;
        }
        if (self.approvals_job) |job| {
            job.deinit();
            self.approvals_job = null;
        }
        if (self.network) |*dialog| dialog.loading.clear();
        if (self.notifs) |*dialog| dialog.loading.clear();
    }

    /// Release all dialog state, feeds, snapshots and pending confirmations.
    pub fn deinit(self: *SessionDialogs) void {
        self.shutdown();
        self.clearQuick();
        if (self.quick_arena) |*arena| {
            arena.deinit();
            self.quick_arena = null;
        }
        if (self.notifs) |*dialog| {
            dialog.deinit();
            self.notifs = null;
        }
        if (self.notifs_renderer) |*renderer| {
            renderer.deinit();
            self.notifs_renderer = null;
        }
        if (self.network) |*dialog| {
            dialog.deinit();
            self.network = null;
        }
        if (self.network_renderer) |*renderer| {
            renderer.deinit();
            self.network_renderer = null;
        }
        self.* = .{};
    }

    /// Build the vtable hook handed to `tui.session.runnerWithProvider`.
    pub fn provider(self: *SessionDialogs) tui.session.DialogProvider {
        return .{ .ctx = self, .vtable = &provider_vtable };
    }

    pub fn allocatorFor(self: *SessionDialogs, host: *tui.session.DialogHost) std.mem.Allocator {
        if (self.allocator == null) self.allocator = host.allocator;
        return host.allocator;
    }

    pub fn clearQuick(self: *SessionDialogs) void {
        if (self.pending_quick_host) |host| {
            if (self.allocator) |a| a.free(host);
            self.pending_quick_host = null;
        }
        self.quick_opposite.deinit(self.allocator orelse return);
        self.quick_opposite = .empty;
        if (self.quick_policies.len > 0) {
            if (self.allocator) |a| sandbox.backend.freeItems(sandbox.backend.PolicyRule, a, self.quick_policies);
            self.quick_policies = &.{};
        }
        self.quick_fallback_resource = false;
    }

    pub fn pushDiagnostic(self: *SessionDialogs, host: *tui.session.DialogHost, text: []const u8) void {
        self.ensureNotifs(host) catch return;
        if (self.notifs) |*dialog| dialog.pushDiagnostic(text, 0) catch |log_err| security.log.warn("failed to add network diagnostic", log_err);
    }

    pub fn setBlockedHosts(self: *SessionDialogs, host: *tui.session.DialogHost, count: u32) void {
        _ = self;
        var counts = host.menu_model.counts;
        counts.blocked_hosts = count;
        host.menu_model.setCounts(counts);
    }

    pub fn syncBlockedHostsFromDialog(self: *SessionDialogs, host: *tui.session.DialogHost) void {
        if (self.network) |*dialog| self.setBlockedHosts(host, dialog.blockedHostCount());
    }

    pub fn noteApprovalResponse(self: *SessionDialogs, host: *tui.session.DialogHost, open_approvals: usize) void {
        _ = self;
        host.recordApprovalResponse(open_approvals);
    }

    pub fn ensureNotifs(self: *SessionDialogs, host: *tui.session.DialogHost) Error!void {
        const alloc = self.allocatorFor(host);
        if (self.notifs) |*existing| {
            if (!std.mem.eql(u8, existing.approvals.activeSandbox(), host.sandbox_name)) {
                if (self.approvals_job) |job| {
                    job.deinit();
                    self.approvals_job = null;
                }
                existing.deinit();
                self.notifs = null;
            }
        }
        if (self.notifs == null) {
            self.notifs = try notifs_dialog.NotifsDialog.init(alloc, host.sandbox_name);
            if (self.notifs_renderer == null) self.notifs_renderer = notifs_dialog.NotifsDialogRenderer.init(alloc);
        }
    }

    pub fn ensureNetwork(self: *SessionDialogs, host: *tui.session.DialogHost) Error!void {
        const alloc = self.allocatorFor(host);
        if (self.network) |*existing| {
            if (!std.mem.eql(u8, existing.sandbox_name, host.sandbox_name)) {
                if (self.network_job) |job| {
                    job.deinit();
                    self.network_job = null;
                }
                existing.deinit();
                self.network = null;
            }
        }
        if (self.network == null) {
            self.network = try NetworkDialog.init(alloc, host.sandbox_name);
            if (self.network_renderer == null) self.network_renderer = NetworkDialogRenderer.init(alloc);
        }
    }

    pub fn spawnNetworkJob(self: *SessionDialogs, host: *tui.session.DialogHost, task: NetworkJob.Task, initial_msg: []const u8) void {
        const alloc = self.allocatorFor(host);
        var owned_task = task;
        const job = alloc.create(NetworkJob) catch {
            owned_task.deinit(alloc);
            return;
        };
        const sbx_copy = alloc.dupe(u8, host.sandbox_name) catch {
            owned_task.deinit(alloc);
            alloc.destroy(job);
            return;
        };
        job.* = .{
            .allocator = alloc,
            .backend = host.backend,
            .sandbox_name = sbx_copy,
            .task = owned_task,
        };
        job.progress.set(initial_msg);
        if (self.network) |*dialog| {
            dialog.loading.set(initial_msg, tui.loader.frameForMs(host.now_ms));
        }
        host.dialog_busy = true;
        self.network_job = job;
        job.start();
    }

    pub fn spawnApprovalsJob(self: *SessionDialogs, host: *tui.session.DialogHost, task: ApprovalsJob.Task, initial_msg: []const u8) void {
        const alloc = self.allocatorFor(host);
        var owned_task = task;
        const job = alloc.create(ApprovalsJob) catch {
            owned_task.deinit(alloc);
            return;
        };
        const sbx_copy = alloc.dupe(u8, host.sandbox_name) catch {
            owned_task.deinit(alloc);
            alloc.destroy(job);
            return;
        };
        job.* = .{
            .allocator = alloc,
            .backend = host.backend,
            .sandbox_name = sbx_copy,
            .task = owned_task,
        };
        job.progress.set(initial_msg);
        if (self.notifs) |*dialog| {
            dialog.loading.set(initial_msg, tui.loader.frameForMs(host.now_ms));
        }
        host.dialog_busy = true;
        self.approvals_job = job;
        job.start();
    }

    pub fn applySnapshotToNetwork(dialog: *NetworkDialog, snap: *NetworkSnapshot, clear_feedback: bool) void {
        if (clear_feedback) dialog.clearFeedback();
        if (snap.connections) |items| {
            snap.connections = null;
            dialog.freeConnections();
            dialog.connections = items;
            dialog.clampConnections();
            dialog.pruneCheckedHosts();
        }
        if (snap.rules) |items| {
            snap.rules = null;
            dialog.freeRules();
            dialog.rules = items;
            dialog.clampRules();
        }
        if (snap.approvals) |items| {
            snap.approvals = null;
            dialog.approvals.replaceFromOwnedApprovals(items) catch |log_err| security.log.warn("failed to replace approvals", log_err);
        }
        if (snap.first_error) |msg| {
            dialog.setError(msg) catch |log_err| security.log.warn("failed to show network dialog error", log_err);
        }
    }

    pub fn finishNetworkJob(self: *SessionDialogs, host: *tui.session.DialogHost, job: *NetworkJob) void {
        defer job.deinit();
        const dialog = if (self.network) |*d| d else return;
        dialog.loading.clear();
        const detached = job.detached;

        switch (job.result) {
            .none => {},
            .refresh => |*snap| {
                applySnapshotToNetwork(dialog, snap, true);
                self.syncBlockedHostsFromDialog(host);
            },
            .hosts_done => |*r| {
                for (r.succeeded_hosts.items) |h| _ = dialog.removeCheckedHost(h);
                if (r.snapshot) |*snap| applySnapshotToNetwork(dialog, snap, false);
                if (!r.is_batch) {
                    if (r.succeeded_hosts.items.len > 0) {
                        dialog.setDecisionSuccess(r.decision, r.succeeded_hosts.items[0]) catch |log_err| security.log.warn("failed to show approval decision feedback", log_err);
                        if (r.from_manual and !detached) {
                            dialog.layer = .root;
                            dialog.manual_len = 0;
                            @memset(&dialog.manual_buf, 0);
                        }
                    } else if (r.first_detail) |detail| {
                        dialog.setError(detail) catch |log_err| security.log.warn("failed to show network dialog detail error", log_err);
                    }
                } else {
                    const action_word: []const u8 = if (r.decision == .allow) "Allowed" else "Denied";
                    if (std.fmt.allocPrint(dialog.allocator, "{s} {d}/{d}", .{ action_word, r.succeeded_hosts.items.len, r.total })) |summary| {
                        defer dialog.allocator.free(summary);
                        var success_buf: [160]u8 = undefined;
                        const success_raw: ?[]const u8 = if (r.succeeded_hosts.items.len > 0)
                            std.fmt.bufPrint(&success_buf, "\u{2713} {s}", .{summary}) catch null
                        else
                            null;
                        if (r.failed == 0) {
                            if (success_raw) |text| dialog.setSuccess(text) catch |log_err| security.log.warn("failed to show network success feedback", log_err);
                        } else {
                            const detail = r.first_detail orelse "failed";
                            if (std.fmt.allocPrint(dialog.allocator, "{s} ({d} failed): {s}", .{ summary, r.failed, detail })) |err_raw| {
                                defer dialog.allocator.free(err_raw);
                                dialog.setBatchFeedback(success_raw, err_raw, null) catch |log_err| security.log.warn("failed to show batch feedback", log_err);
                            } else |_| {}
                        }
                    } else |_| {}
                }
                self.syncBlockedHostsFromDialog(host);
            },
            .hosts_conflict => |*r| {
                for (r.succeeded_hosts.items) |h| _ = dialog.removeCheckedHost(h);
                if (r.refreshed_snapshot) |*snap| applySnapshotToNetwork(dialog, snap, false);
                var refreshed_any = dialog.rules.len > 0;
                if (r.refreshed_rules) |items| {
                    r.refreshed_rules = null;
                    dialog.freeRules();
                    dialog.rules = items;
                    dialog.clampRules();
                    refreshed_any = true;
                } else if (r.policy_ls_error) |msg| {
                    dialog.setError(msg) catch |log_err| security.log.warn("failed to show policy operation error", log_err);
                    refreshed_any = false;
                }
                if (!detached) {
                    if (refreshed_any) {
                        if (policy.findOppositeSandboxRules(dialog.allocator, dialog.rules, dialog.sandbox_name, r.host, r.decision)) |fresh_opp| {
                            defer dialog.allocator.free(fresh_opp);
                            if (fresh_opp.len > 0) {
                                dialog.openConflictConfirm(r.host, r.decision, fresh_opp, false, r.conflict_message) catch |log_err| security.log.warn("failed to open conflict confirmation", log_err);
                            } else {
                                dialog.openConflictConfirm(r.host, r.decision, &.{}, true, r.conflict_message) catch |log_err| security.log.warn("failed to open conflict confirmation", log_err);
                            }
                        } else |_| {
                            dialog.openConflictConfirm(r.host, r.decision, &.{}, true, r.conflict_message) catch |log_err| security.log.warn("failed to open conflict confirmation", log_err);
                        }
                    } else {
                        dialog.openConflictConfirm(r.host, r.decision, &.{}, true, r.conflict_message) catch |log_err| security.log.warn("failed to open conflict confirmation", log_err);
                    }
                }
                self.syncBlockedHostsFromDialog(host);
            },
            .conflict_resolved => |*r| {
                dialog.clearPending();
                dialog.layer = .root;
                if (r.err) |err| {
                    dialog.applyOperationError(err, r.backend_message) catch |log_err| security.log.warn("failed to show operation error", log_err);
                } else {
                    _ = dialog.removeCheckedHost(r.host);
                    if (r.snapshot) |*snap| applySnapshotToNetwork(dialog, snap, false);
                    dialog.setDecisionSuccess(r.decision, r.host) catch |log_err| security.log.warn("failed to show decision success", log_err);
                }
                self.syncBlockedHostsFromDialog(host);
            },
            .rule_removed => |*r| {
                dialog.clearPending();
                dialog.layer = .root;
                if (r.err) |err| {
                    dialog.applyOperationError(err, r.backend_message) catch |log_err| security.log.warn("failed to show operation error", log_err);
                } else {
                    if (r.snapshot) |*snap| applySnapshotToNetwork(dialog, snap, false);
                    dialog.setSuccess("\u{2713} Removed rule") catch |log_err| security.log.warn("failed to show rule removal success", log_err);
                }
                self.syncBlockedHostsFromDialog(host);
            },
            .approvals_responded => |*r| {
                const before = dialog.approvals.responseCount();
                const outcome = dialog.approvals.applyRespondResult(r) catch approvals.BatchOutcome{};
                if (outcome.succeeded > 0) {
                    _ = dialog.approvals.consumeCounterUpdate();
                    dialog.syncTuiCounters();
                }
                if (dialog.approvals.responseCount() != before) {
                    self.noteApprovalResponse(host, dialog.approvals.count());
                }
            },
        }
    }

    pub fn finishApprovalsJob(self: *SessionDialogs, host: *tui.session.DialogHost, job: *ApprovalsJob) void {
        defer job.deinit();
        const dialog = if (self.notifs) |*d| d else return;
        dialog.loading.clear();
        const detached = job.detached;

        switch (job.result) {
            .none => {},
            .approvals_loaded => |*r| {
                if (r.items) |items| {
                    r.items = null;
                    dialog.approvals.replaceFromOwnedApprovals(items) catch |log_err| security.log.warn("failed to apply approval refresh", log_err);
                } else if (r.err_msg) |msg| {
                    dialog.approvals.setExternalError(msg) catch |log_err| security.log.warn("failed to show approval error", log_err);
                }
                dialog.syncTuiCounters();
            },
            .approvals_responded => |*r| {
                const before = dialog.approvals.responseCount();
                const outcome = dialog.approvals.applyRespondResult(r) catch approvals.BatchOutcome{};
                if (outcome.succeeded > 0) {
                    _ = dialog.approvals.consumeCounterUpdate();
                    dialog.syncTuiCounters();
                }
                if (dialog.approvals.responseCount() != before) {
                    self.noteApprovalResponse(host, dialog.approvals.count());
                }
            },
            .quick_allowed => |host_name| {
                self.clearQuick();
                var msg_buf: [300]u8 = undefined;
                if (std.fmt.bufPrint(&msg_buf, "\u{2713} Allowed {s}", .{host_name})) |msg| {
                    dialog.approvals.setExternalSuccess(msg) catch |log_err| security.log.warn("failed to show approval success", log_err);
                } else |_| {}
            },
            .quick_conflict => |*r| {
                self.clearQuick();
                if (!detached) {
                    const alloc = self.allocatorFor(host);
                    self.quick_policies = r.policies;
                    r.policies = &.{};
                    self.pending_quick_host = alloc.dupe(u8, r.host) catch null;
                    self.quick_fallback_resource = r.fallback_resource;
                    if (!r.fallback_resource) {
                        if (policy.findOppositeSandboxRules(alloc, self.quick_policies, host.sandbox_name, r.host, .allow)) |opp| {
                            defer alloc.free(opp);
                            if (opp.len > 0) {
                                self.quick_opposite.ensureTotalCapacity(alloc, opp.len) catch |log_err| security.log.warn("failed to reserve quick-confirm rules", log_err);
                                for (opp) |rule| self.quick_opposite.appendAssumeCapacity(rule);
                            } else {
                                self.quick_fallback_resource = true;
                            }
                        } else |_| {
                            self.quick_fallback_resource = true;
                        }
                    }
                }
            },
            .quick_error => |msg| {
                self.clearQuick();
                self.pushDiagnostic(host, msg);
                dialog.approvals.setExternalError(msg) catch |log_err| security.log.warn("failed to show approval error", log_err);
            },
        }
    }

    pub fn open(self: *SessionDialogs, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        if (kind == .approvals or kind == .network) {
            const summary = host.worker.summary();
            self.open_dialog = kind;
            self.last_approval_epoch = summary.approval_epoch;
            self.last_network_generation = summary.resync_generation;
        }
        switch (kind) {
            .approvals => {
                self.ensureNotifs(host) catch return;
                if (self.notifs) |*dialog| {
                    dialog.attachTui(host.status_bar, host.osc2);
                    dialog.setUnreadCount(0);
                    if (host.async_jobs) {
                        if (self.approvals_job) |job| {
                            job.detached = false;
                            job.progress.syncToDisplay(&dialog.loading, host.now_ms);
                            host.dialog_busy = true;
                        } else {
                            self.spawnApprovalsJob(host, .load_approvals, "Loading open approvals...");
                        }
                    } else {
                        dialog.loadFromBackend(host.backend) catch |log_err| security.log.warn("failed to refresh network dialog", log_err);
                        dialog.syncTuiCounters();
                    }
                }
            },
            .network => {
                self.ensureNetwork(host) catch return;
                if (self.network) |*dialog| {
                    const summary = host.worker.summary();
                    dialog.attachTui(host.status_bar, host.osc2, @intCast(@min(summary.unread_count, std.math.maxInt(u32))));
                    if (host.async_jobs) {
                        if (self.network_job) |job| {
                            job.detached = false;
                            job.progress.syncToDisplay(&dialog.loading, host.now_ms);
                            host.dialog_busy = true;
                        } else {
                            self.spawnNetworkJob(host, .refresh, "Loading connections...");
                        }
                    } else {
                        dialog.refreshFromBackend(host.backend) catch |log_err| security.log.warn("failed to refresh network dialog", log_err);
                        self.syncBlockedHostsFromDialog(host);
                    }
                }
            },
            else => {},
        }
    }

    pub fn close(self: *SessionDialogs, kind: tui.focus.DialogKind) void {
        if (self.open_dialog) |open_kind| {
            if (open_kind == kind) self.open_dialog = null;
        }
        switch (kind) {
            .approvals => {
                if (self.approvals_job) |job| job.detached = true;
                self.clearQuick();
            },
            .network => {
                if (self.network_job) |job| job.detached = true;
                if (self.network) |*dialog| dialog.cancelSublayer();
            },
            else => {},
        }
    }

    pub fn startAsyncNetworkDecision(
        self: *SessionDialogs,
        host: *tui.session.DialogHost,
        dialog: *NetworkDialog,
        decision: sandbox.backend.Decision,
        is_batch: bool,
        from_manual: bool,
        single_host: ?[]const u8,
    ) void {
        const alloc = self.allocatorFor(host);
        dialog.clearFeedback();
        const verb: []const u8 = if (decision == .allow) "Allowing" else "Denying";

        if (!is_batch) {
            const raw_host = single_host orelse return;
            security.input.validateHostname(raw_host) catch |err| {
                dialog.setError(validationMessage(err)) catch |log_err| security.log.warn("failed to show host validation error", log_err);
                return;
            };
            const opposite = policy.findOppositeSandboxRules(alloc, dialog.rules, dialog.sandbox_name, raw_host, decision) catch return;
            defer alloc.free(opposite);
            if (opposite.len > 0) {
                dialog.openConflictConfirm(raw_host, decision, opposite, false, null) catch |log_err| security.log.warn("failed to open conflict confirmation", log_err);
                return;
            }
            const targets = alloc.alloc(NetworkJob.HostTarget, 1) catch return;
            const copy = alloc.dupe(u8, raw_host) catch {
                alloc.free(targets);
                return;
            };
            targets[0] = .{ .host = copy, .known_opposite = false };
            var msg_buf: [300]u8 = undefined;
            const msg = std.fmt.bufPrint(&msg_buf, "{s} {s}...", .{ verb, raw_host }) catch "Applying network rule...";
            self.spawnNetworkJob(host, .{ .apply_hosts = .{
                .targets = targets,
                .decision = decision,
                .is_batch = false,
                .from_manual = from_manual,
            } }, msg);
            return;
        }

        dialog.pruneCheckedHosts();
        if (dialog.checked_hosts.items.len == 0) return;
        var collected = dialog.collectVisibleCheckedTargets() catch return;
        defer dialog.freeTargetHosts(&collected);
        if (collected.items.len == 0) return;

        // If the first target already conflicts in the current rules snapshot,
        // prompt immediately without spawning a worker thread.
        if (security.input.validateHostname(collected.items[0])) |_| {
            const first_opp = policy.findOppositeSandboxRules(alloc, dialog.rules, dialog.sandbox_name, collected.items[0], decision) catch return;
            defer alloc.free(first_opp);
            if (first_opp.len > 0) {
                dialog.openConflictConfirm(collected.items[0], decision, first_opp, false, null) catch |log_err| security.log.warn("failed to open conflict confirmation", log_err);
                return;
            }
        } else |_| {}

        const targets = alloc.alloc(NetworkJob.HostTarget, collected.items.len) catch return;
        var filled: usize = 0;
        errdefer {
            for (targets[0..filled]) |t| alloc.free(t.host);
            alloc.free(targets);
        }
        for (collected.items) |h| {
            const copy = alloc.dupe(u8, h) catch {
                for (targets[0..filled]) |t| alloc.free(t.host);
                alloc.free(targets);
                return;
            };
            var known_opp = false;
            if (policy.findOppositeSandboxRules(alloc, dialog.rules, dialog.sandbox_name, h, decision)) |opp| {
                known_opp = opp.len > 0;
                alloc.free(opp);
            } else |_| {}
            targets[filled] = .{ .host = copy, .known_opposite = known_opp };
            filled += 1;
        }

        var msg_buf: [300]u8 = undefined;
        const msg = if (targets.len > 1)
            std.fmt.bufPrint(&msg_buf, "{s} 1/{d}: {s}...", .{ verb, targets.len, targets[0].host }) catch "Applying network rules..."
        else
            std.fmt.bufPrint(&msg_buf, "{s} {s}...", .{ verb, targets[0].host }) catch "Applying network rule...";
        self.spawnNetworkJob(host, .{ .apply_hosts = .{
            .targets = targets,
            .decision = decision,
            .is_batch = true,
            .from_manual = false,
        } }, msg);
    }

    pub fn startAsyncNetworkConfirm(self: *SessionDialogs, host: *tui.session.DialogHost, dialog: *NetworkDialog) void {
        const alloc = self.allocatorFor(host);
        const kind = dialog.pending_kind orelse {
            dialog.cancelSublayer();
            return;
        };
        switch (kind) {
            .remove_rule => {
                const rule = dialog.pending_rule orelse {
                    dialog.cancelSublayer();
                    return;
                };
                if (!policy.isRemovableSandboxNetworkRule(rule, dialog.sandbox_name)) {
                    dialog.clearPending();
                    dialog.layer = .root;
                    dialog.applyOperationError(error.NonRemovableRule, null) catch |log_err| security.log.warn("failed to show rule removal error", log_err);
                    return;
                }
                const id = rule.id orelse {
                    dialog.clearPending();
                    dialog.layer = .root;
                    dialog.applyOperationError(error.InvalidRuleId, null) catch |log_err| security.log.warn("failed to show rule removal error", log_err);
                    return;
                };
                security.input.validatePolicyRuleId(id) catch {
                    dialog.clearPending();
                    dialog.layer = .root;
                    dialog.applyOperationError(error.InvalidRuleId, null) catch |log_err| security.log.warn("failed to show rule removal error", log_err);
                    return;
                };
                const id_copy = alloc.dupe(u8, id) catch return;
                var msg_buf: [300]u8 = undefined;
                const msg = std.fmt.bufPrint(&msg_buf, "Removing rule {s}...", .{id}) catch "Removing rule...";
                self.spawnNetworkJob(host, .{ .remove_rule = .{ .rule_id = id_copy } }, msg);
            },
            .conflict => {
                const decision = dialog.pending_decision;
                const target_host = dialog.pending_host orelse {
                    dialog.cancelSublayer();
                    return;
                };
                const targets = policy.prepareConflictRemovalTargets(
                    alloc,
                    dialog.sandbox_name,
                    target_host,
                    dialog.pending_opposite.items,
                    dialog.pending_fallback_resource,
                ) catch |err| {
                    dialog.clearPending();
                    dialog.layer = .root;
                    dialog.applyOperationError(err, null) catch |log_err| security.log.warn("failed to show operation error", log_err);
                    return;
                };
                const host_copy = alloc.dupe(u8, target_host) catch {
                    for (targets) |t| t.deinit(alloc);
                    alloc.free(targets);
                    return;
                };
                var msg_buf: [300]u8 = undefined;
                const msg = std.fmt.bufPrint(&msg_buf, "Removing conflicting rule(s) for {s}...", .{target_host}) catch "Resolving conflict...";
                self.spawnNetworkJob(host, .{ .resolve_conflict = .{
                    .host = host_copy,
                    .decision = decision,
                    .targets = targets,
                } }, msg);
            },
        }
    }

    pub fn startAsyncNetworkApprovalRespond(
        self: *SessionDialogs,
        host: *tui.session.DialogHost,
        dialog: *NetworkDialog,
        mode: approvals.RespondMode,
    ) void {
        const plan = (dialog.approvals.prepareRespondPlan(.host_user_key, mode) catch return) orelse return;
        const verb: []const u8 = if (mode == .grant) "Approving" else "Dismissing";
        var msg_buf: [300]u8 = undefined;
        const msg = if (plan.targets.items.len > 1) blk: {
            const first = plan.targets.items[0];
            const label = if (first.title.len > 0) first.title else first.id;
            break :blk std.fmt.bufPrint(&msg_buf, "{s} 1/{d}: {s}...", .{ verb, plan.targets.items.len, label }) catch "Responding to approvals...";
        } else if (plan.targets.items.len == 1) blk: {
            const first = plan.targets.items[0];
            const label = if (first.title.len > 0) first.title else first.id;
            break :blk std.fmt.bufPrint(&msg_buf, "{s} {s}...", .{ verb, label }) catch "Responding to approval...";
        } else "Responding to approval...";
        self.spawnNetworkJob(host, .{ .respond_approvals = plan }, msg);
    }

    pub fn startAsyncNotifsApprovalRespond(
        self: *SessionDialogs,
        host: *tui.session.DialogHost,
        dialog: *notifs_dialog.NotifsDialog,
        mode: approvals.RespondMode,
    ) void {
        const plan = (dialog.approvals.prepareRespondPlan(.host_user_key, mode) catch return) orelse return;
        const verb: []const u8 = if (mode == .grant) "Approving" else "Dismissing";
        var msg_buf: [300]u8 = undefined;
        const msg = if (plan.targets.items.len > 1) blk: {
            const first = plan.targets.items[0];
            const label = if (first.title.len > 0) first.title else first.id;
            break :blk std.fmt.bufPrint(&msg_buf, "{s} 1/{d}: {s}...", .{ verb, plan.targets.items.len, label }) catch "Responding to approvals...";
        } else if (plan.targets.items.len == 1) blk: {
            const first = plan.targets.items[0];
            const label = if (first.title.len > 0) first.title else first.id;
            break :blk std.fmt.bufPrint(&msg_buf, "{s} {s}...", .{ verb, label }) catch "Responding to approval...";
        } else "Responding to approval...";
        self.spawnApprovalsJob(host, .{ .respond_approvals = plan }, msg);
    }

    pub fn startAsyncQuickConfirm(self: *SessionDialogs, host: *tui.session.DialogHost) void {
        const alloc = self.allocatorFor(host);
        const pending = self.pending_quick_host orelse return;
        const targets = policy.prepareConflictRemovalTargets(
            alloc,
            host.sandbox_name,
            pending,
            self.quick_opposite.items,
            self.quick_fallback_resource,
        ) catch |err| {
            var msg_buf: [256]u8 = undefined;
            const msg = std.fmt.bufPrint(&msg_buf, "conflict resolution failed: {s}", .{@errorName(err)}) catch "conflict resolution failed";
            self.pushDiagnostic(host, msg);
            self.clearQuick();
            return;
        };
        const host_copy = alloc.dupe(u8, pending) catch {
            for (targets) |t| t.deinit(alloc);
            alloc.free(targets);
            return;
        };
        var msg_buf: [300]u8 = undefined;
        const msg = std.fmt.bufPrint(&msg_buf, "Removing conflicting rule(s) for {s}...", .{pending}) catch "Resolving conflict...";
        self.spawnApprovalsJob(host, .{ .confirm_quick_allow = .{
            .host = host_copy,
            .targets = targets,
        } }, msg);
    }

    pub fn quickAllowCallback(ctx: ?*anyopaque, host_name: []const u8) void {
        const self: *SessionDialogs = @ptrCast(@alignCast(ctx.?));
        const host = self.active_host orelse return;
        if (host.async_jobs) {
            const alloc = self.allocatorFor(host);
            const host_copy = alloc.dupe(u8, host_name) catch return;
            var msg_buf: [300]u8 = undefined;
            const msg = std.fmt.bufPrint(&msg_buf, "Checking rules for {s}...", .{host_name}) catch "Checking rules...";
            self.spawnApprovalsJob(host, .{ .quick_allow = host_copy }, msg);
            return;
        }
        self.startQuickAllow(host, host_name);
    }

    pub fn loadQuickPoliciesAndOpposite(
        self: *SessionDialogs,
        host: *tui.session.DialogHost,
        host_name: []const u8,
    ) bool {
        const alloc = self.allocatorFor(host);
        if (self.quick_policies.len > 0) {
            sandbox.backend.freeItems(sandbox.backend.PolicyRule, alloc, self.quick_policies);
            self.quick_policies = &.{};
        }
        self.quick_opposite.deinit(alloc);
        self.quick_opposite = .empty;
        self.quick_fallback_resource = false;
        self.quick_policies = switch (host.backend.listPolicies(alloc, host.sandbox_name)) {
            .ok => |items| items,
            .err => |be_val| {
                var be = be_val;
                defer be.deinit(alloc);
                const msg = std.fmt.allocPrint(alloc, "policy ls failed: {s}", .{be.summary()}) catch return false;
                defer alloc.free(msg);
                self.pushDiagnostic(host, msg);
                return false;
            },
        };
        const opposite = policy.findOppositeSandboxRules(
            alloc,
            self.quick_policies,
            host.sandbox_name,
            host_name,
            .allow,
        ) catch |err| switch (err) {
            error.OutOfMemory => return false,
            else => return false,
        };
        defer alloc.free(opposite);
        if (opposite.len > 0) {
            self.quick_opposite.ensureTotalCapacity(alloc, opposite.len) catch return false;
            for (opposite) |rule| self.quick_opposite.appendAssumeCapacity(rule);
            self.quick_fallback_resource = false;
        } else {
            self.quick_fallback_resource = true;
        }
        self.pending_quick_host = alloc.dupe(u8, host_name) catch return false;
        return true;
    }

    pub fn startQuickAllow(self: *SessionDialogs, host: *tui.session.DialogHost, host_name: []const u8) void {
        self.clearQuick();
        const alloc = self.allocatorFor(host);
        self.quick_policies = switch (host.backend.listPolicies(alloc, host.sandbox_name)) {
            .ok => |items| items,
            .err => |be_val| {
                var be = be_val;
                defer be.deinit(alloc);
                const msg = std.fmt.allocPrint(alloc, "policy ls failed: {s}", .{be.summary()}) catch return;
                defer alloc.free(msg);
                self.pushDiagnostic(host, msg);
                return;
            },
        };
        const opposite = policy.findOppositeSandboxRules(
            alloc,
            self.quick_policies,
            host.sandbox_name,
            host_name,
            .allow,
        ) catch |err| switch (err) {
            error.OutOfMemory => {
                self.clearQuick();
                return;
            },
            else => {
                self.clearQuick();
                return;
            },
        };
        defer alloc.free(opposite);
        if (opposite.len > 0) {
            self.pending_quick_host = alloc.dupe(u8, host_name) catch {
                self.clearQuick();
                return;
            };
            self.quick_opposite.ensureTotalCapacity(alloc, opposite.len) catch {
                self.clearQuick();
                return;
            };
            for (opposite) |rule| self.quick_opposite.appendAssumeCapacity(rule);
            self.quick_fallback_resource = false;
            return;
        }
        if (policy.allowHost(alloc, host.backend, host.sandbox_name, host_name, .host_user_key)) |_| {
            switch (host.backend.listPolicies(alloc, host.sandbox_name)) {
                .ok => |items| sandbox.backend.freeItems(sandbox.backend.PolicyRule, alloc, items),
                .err => |be_val| {
                    var be = be_val;
                    be.deinit(alloc);
                },
            }
            self.clearQuick();
        } else |err| switch (err) {
            error.Conflict => {
                // E2: refresh policy ls and remove matching opposite rules by --id;
                // only fall back to --resource when no matching rule exists.
                if (!self.loadQuickPoliciesAndOpposite(host, host_name)) self.clearQuick();
            },
            else => {
                self.pushDiagnostic(host, "policy allow failed");
                self.clearQuick();
            },
        }
    }

    pub fn confirmQuick(self: *SessionDialogs, host: *tui.session.DialogHost) void {
        const pending = self.pending_quick_host orelse return;
        const host_copy = host.allocator.dupe(u8, pending) catch return;
        defer host.allocator.free(host_copy);
        var backend_message: ?[]u8 = null;
        defer if (backend_message) |m| host.allocator.free(m);
        if (self.quick_fallback_resource) {
            const result = policy.resolveConflictByResourceAndRetryWithMessage(
                host.allocator,
                host.backend,
                host.sandbox_name,
                host_copy,
                .allow,
                .host_user_key,
                &backend_message,
            );
            if (result) |_| {} else |err| {
                const msg = if (backend_message) |text|
                    std.fmt.allocPrint(host.allocator, "policy allow failed: {s}", .{text}) catch null
                else
                    std.fmt.allocPrint(host.allocator, "policy allow failed: {s}", .{@errorName(err)}) catch null;
                defer if (msg) |m| host.allocator.free(m);
                if (msg) |m| self.pushDiagnostic(host, m);
            }
            self.clearQuick();
            return;
        }
        const result = policy.resolveConflictAndRetryWithMessage(
            host.allocator,
            host.backend,
            host.sandbox_name,
            host_copy,
            .allow,
            self.quick_opposite.items,
            .host_user_key,
            &backend_message,
        );
        if (result) |_| {} else |err| {
            const msg = if (backend_message) |text|
                std.fmt.allocPrint(host.allocator, "conflict resolution failed: {s}", .{text}) catch null
            else
                std.fmt.allocPrint(host.allocator, "conflict resolution failed: {s}", .{@errorName(err)}) catch null;
            defer if (msg) |m| host.allocator.free(m);
            if (msg) |m| self.pushDiagnostic(host, m);
        }
        self.clearQuick();
    }

    pub fn key(self: *SessionDialogs, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, vkey: vaxis.Key) void {
        const alloc = self.allocatorFor(host);
        _ = alloc;
        self.active_host = host;
        defer self.active_host = null;
        switch (kind) {
            .approvals => {
                if (self.approvals_job != null) return;
                if (self.pending_quick_host != null) {
                    const ch = plainChar(vkey);
                    if (vkey.codepoint == vaxis.Key.enter or (ch != null and (ch.? == 'y' or ch.? == 'Y'))) {
                        if (host.async_jobs) {
                            self.startAsyncQuickConfirm(host);
                        } else {
                            self.confirmQuick(host);
                        }
                    } else if (vkey.codepoint == vaxis.Key.escape or (ch != null and (ch.? == 'n' or ch.? == 'N'))) {
                        self.clearQuick();
                    }
                    return;
                }
                if (self.notifs) |*dialog| {
                    const nkey = mapNotifsKey(vkey) orelse return;
                    if (host.async_jobs and dialog.section == .approvals) {
                        switch (nkey) {
                            .enter => {
                                self.startAsyncNotifsApprovalRespond(host, dialog, .grant);
                                return;
                            },
                            .char => |ch| switch (ch) {
                                'y' => {
                                    self.startAsyncNotifsApprovalRespond(host, dialog, .grant);
                                    return;
                                },
                                'x' => {
                                    self.startAsyncNotifsApprovalRespond(host, dialog, .dismiss);
                                    return;
                                },
                                else => {},
                            },
                            else => {},
                        }
                    }
                    const before = dialog.approvals.responseCount();
                    dialog.handleKey(nkey, .host_user_key, host.backend, .{
                        .ctx = self,
                        .call = quickAllowCallback,
                    }) catch |log_err| security.log.warn("failed to prepare network action", log_err);
                    if (dialog.approvals.responseCount() != before) {
                        self.noteApprovalResponse(host, dialog.approvals.count());
                    }
                }
            },
            .network => {
                if (self.network_job != null) return;
                if (self.network) |*dialog| {
                    const nkey = mapKey(vkey) orelse return;
                    if (host.async_jobs) {
                        switch (dialog.layer) {
                            .root => switch (dialog.section) {
                                .connections => switch (nkey) {
                                    .char => |ch| switch (ch) {
                                        'a' => {
                                            if (dialog.checked_hosts.items.len > 0) {
                                                self.startAsyncNetworkDecision(host, dialog, .allow, true, false, null);
                                            } else if (dialog.selectedConnection()) |entry| {
                                                self.startAsyncNetworkDecision(host, dialog, .allow, false, false, entry.host);
                                            }
                                            return;
                                        },
                                        'b' => {
                                            if (dialog.checked_hosts.items.len > 0) {
                                                self.startAsyncNetworkDecision(host, dialog, .deny, true, false, null);
                                            } else if (dialog.selectedConnection()) |entry| {
                                                self.startAsyncNetworkDecision(host, dialog, .deny, false, false, entry.host);
                                            }
                                            return;
                                        },
                                        else => {},
                                    },
                                    else => {},
                                },
                                .approvals => switch (nkey) {
                                    .enter => {
                                        self.startAsyncNetworkApprovalRespond(host, dialog, .grant);
                                        return;
                                    },
                                    .char => |ch| switch (ch) {
                                        'y' => {
                                            self.startAsyncNetworkApprovalRespond(host, dialog, .grant);
                                            return;
                                        },
                                        'x' => {
                                            self.startAsyncNetworkApprovalRespond(host, dialog, .dismiss);
                                            return;
                                        },
                                        else => {},
                                    },
                                    else => {},
                                },
                                .rules => {},
                            },
                            .sub_form => {
                                if (nkey == .enter) {
                                    const manual_host = dialog.manual_buf[0..dialog.manual_len];
                                    self.startAsyncNetworkDecision(host, dialog, dialog.manual_mode, false, true, manual_host);
                                    return;
                                }
                            },
                            .confirm => {
                                const is_confirm = switch (nkey) {
                                    .enter => true,
                                    .char => |ch| ch == 'y' or ch == 'Y',
                                    else => false,
                                };
                                if (is_confirm) {
                                    self.startAsyncNetworkConfirm(host, dialog);
                                    return;
                                }
                            },
                        }
                    }
                    const before = dialog.approvals.responseCount();
                    dialog.handleKey(nkey, .host_user_key, host.backend) catch |log_err| security.log.warn("failed to handle network dialog key", log_err);
                    if (dialog.approvals.responseCount() != before) {
                        self.noteApprovalResponse(host, dialog.approvals.count());
                    }
                    self.syncBlockedHostsFromDialog(host);
                }
            },
            else => {},
        }
    }

    pub fn paste(self: *SessionDialogs, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, text: []const u8) void {
        if (kind != .network) return;
        if (self.network_job != null) return;
        const dialog = if (self.network) |*d| d else return;
        if (dialog.layer != .sub_form) return;
        for (text) |ch| {
            if (ch >= 0x20 and ch < 0x7f and dialog.manual_len < dialog.manual_buf.len - 1) {
                dialog.manual_buf[dialog.manual_len] = ch;
                dialog.manual_len += 1;
            }
        }
        dialog.manual_buf[dialog.manual_len] = 0;
        _ = host;
    }

    /// @implements(NET-APR-002.I2#ba7a5fd9)
    /// @implements(NET-APR-002.I4#359899c1)
    pub fn event(self: *SessionDialogs, host: *tui.session.DialogHost, ev: *const sandbox.backend.Event) void {
        const is_blocked = std.mem.eql(u8, ev.event_type, "network.blocked") or
            (std.mem.eql(u8, ev.event_type, "policy.network") and
                if (ev.action) |action| std.mem.eql(u8, action, "blocked") else false);
        if (!is_blocked) return;
        const raw_host = ev.host orelse "<unknown>";
        if (self.network) |*network_dialog| {
            network_dialog.applyLiveBlockedEvent(raw_host, ev.count, ev.message) catch |log_err| security.log.warn("failed to apply live blocked event", log_err);
            if (self.open_dialog == .network) host.needs_redraw = true;
        }
        self.ensureNotifs(host) catch return;
        if (self.notifs) |*dialog| {
            const had_len = dialog.feed.len;
            dialog.setUnreadCount(@intCast(@min(host.worker.summary().unread_count, std.math.maxInt(u32))));
            dialog.pushBlocked(raw_host, ev.seq orelse 0, ev.message) catch |log_err| security.log.warn("failed to push blocked connection", log_err);
            if (dialog.feed.len > had_len) {
                var counts = host.menu_model.counts;
                counts.blocked_hosts +|= 1;
                host.menu_model.setCounts(counts);
            }
            if (self.open_dialog == .approvals) host.needs_redraw = true;
        }
    }

    /// @implements(NET-APR-002.I1#4f017c96)
    /// @implements(NET-APR-002.I3#099f05f2)
    pub fn syncLiveDialogs(self: *SessionDialogs, host: *tui.session.DialogHost, summary: sandbox.resync.Summary) void {
        if (summary.approval_epoch != self.last_approval_epoch) {
            var synced = true;
            if (self.open_dialog) |kind| {
                switch (kind) {
                    .approvals => if (self.notifs) |*dialog| {
                        dialog.syncFromEventWorker(host.worker) catch {
                            synced = false;
                        };
                    },
                    .network => if (self.network) |*dialog| {
                        dialog.approvals.syncFromEventWorker(host.worker) catch {
                            synced = false;
                        };
                    },
                    else => {},
                }
            }
            if (synced) {
                self.last_approval_epoch = summary.approval_epoch;
                if (self.open_dialog != null) {
                    host.needs_redraw = true;
                    host.applyLiveCounters(summary);
                }
            }
        }
        if (summary.resync_generation != self.last_network_generation) {
            var synced = true;
            if (self.open_dialog == .network) {
                if (self.network) |*dialog| {
                    if (host.worker.cloneNetworkLog(host.allocator)) |items| {
                        dialog.replaceConnectionsFromOwned(items);
                        self.syncBlockedHostsFromDialog(host);
                        host.needs_redraw = true;
                    } else |_| {
                        synced = false;
                    }
                }
            }
            if (synced) self.last_network_generation = summary.resync_generation;
        }
    }

    pub fn tick(self: *SessionDialogs, host: *tui.session.DialogHost) void {
        self.syncLiveDialogs(host, host.worker.summary());
        if (self.network_job) |job| {
            if (job.done.load(.acquire)) {
                self.network_job = null;
                self.finishNetworkJob(host, job);
                host.needs_redraw = true;
            } else {
                if (self.network) |*dialog| {
                    job.progress.syncToDisplay(&dialog.loading, host.now_ms);
                }
                host.dialog_busy = true;
            }
        }
        if (self.approvals_job) |job| {
            if (job.done.load(.acquire)) {
                self.approvals_job = null;
                self.finishApprovalsJob(host, job);
                host.needs_redraw = true;
            } else {
                if (self.notifs) |*dialog| {
                    job.progress.syncToDisplay(&dialog.loading, host.now_ms);
                }
                host.dialog_busy = true;
            }
        }
    }

    pub fn draw(self: *SessionDialogs, host: *tui.session.DialogHost, win: vaxis.Window, kind: tui.focus.DialogKind) bool {
        switch (kind) {
            .approvals => {
                if (self.approvals_job) |job| {
                    if (self.notifs) |*dialog| {
                        job.progress.syncToDisplay(&dialog.loading, host.now_ms);
                    }
                    host.dialog_busy = true;
                }
                if (self.pending_quick_host != null) {
                    drawQuickConfirm(self, host, win) catch |log_err| security.log.warn("failed to draw quick confirmation", log_err);
                    return true;
                }
                if (self.notifs_renderer) |*renderer| {
                    if (self.notifs) |*dialog| {
                        renderer.drawIntoWindow(win, dialog) catch |log_err| security.log.warn("failed to draw network dialog", log_err);
                        return true;
                    }
                }
                return false;
            },
            .network => {
                if (self.network_job) |job| {
                    if (self.network) |*dialog| {
                        job.progress.syncToDisplay(&dialog.loading, host.now_ms);
                    }
                    host.dialog_busy = true;
                }
                if (self.network_renderer) |*renderer| {
                    if (self.network) |*dialog| {
                        renderer.drawIntoWindow(win, dialog) catch |log_err| security.log.warn("failed to draw network dialog", log_err);
                        return true;
                    }
                }
                return false;
            },
            else => return false,
        }
    }

    pub fn drawQuickConfirm(self: *SessionDialogs, host: *tui.session.DialogHost, win: vaxis.Window) Error!void {
        if (win.width == 0 or win.height == 0) return;
        const arena_ptr = if (self.quick_arena) |*arena| arena else blk: {
            self.quick_arena = std.heap.ArenaAllocator.init(self.allocator orelse host.allocator);
            break :blk &self.quick_arena.?;
        };
        _ = arena_ptr.reset(.retain_capacity);
        const arena = arena_ptr.allocator();
        const theme = tui.tokens.activeTheme();
        const bg = theme.surface_panel;
        const fg = theme.text_primary;
        win.fill(.{ .char = .{ .grapheme = " ", .width = 1 }, .style = .{ .fg = fg.toVaxis(), .bg = bg.toVaxis() } });
        NetworkDialogRenderer.drawBorder(win, theme.border_danger, bg);
        if (win.width < 6 or win.height < 4) return;
        const inner_x: u16 = 2;
        const inner_w: u16 = win.width - 4;
        if (inner_w == 0) return;
        _ = NetworkDialogRenderer.drawCleanText(win, inner_x, 1, "Confirm Network Allow", inner_w, theme.danger, bg, true);
        const clean_host = try NetworkDialogRenderer.cleanField(arena, self.pending_quick_host orelse "");
        if (self.quick_fallback_resource) {
            const line = std.fmt.allocPrint(arena, "Remove opposite sandbox rule by resource {s} and allow it?", .{clean_host}) catch return error.OutOfMemory;
            _ = NetworkDialogRenderer.drawCleanText(win, inner_x, 2, line, inner_w, fg, bg, false);
        } else {
            const line = std.fmt.allocPrint(arena, "Remove {d} opposite sandbox rule(s) and allow {s}?", .{ self.quick_opposite.items.len, clean_host }) catch return error.OutOfMemory;
            _ = NetworkDialogRenderer.drawCleanText(win, inner_x, 2, line, inner_w, fg, bg, false);
            var row: u16 = 3;
            for (self.quick_opposite.items) |rule| {
                if (row + 1 >= win.height - 1) break;
                const clean_id = try NetworkDialogRenderer.cleanField(arena, rule.id orelse "-");
                const clean_resource = try NetworkDialogRenderer.resourceSummary(arena, rule.resources);
                const rline = std.fmt.allocPrint(arena, "  - {s} [{s}] {s}", .{
                    clean_id,
                    if (std.mem.eql(u8, rule.decision, "deny")) "deny" else "allow",
                    clean_resource,
                }) catch return error.OutOfMemory;
                _ = NetworkDialogRenderer.drawCleanText(win, inner_x, row, rline, inner_w, theme.danger, bg, false);
                row += 1;
            }
        }
        const loading_display: ?*const tui.loader.Display = if (self.notifs) |*d| &d.loading else null;
        if (win.height >= 7) {
            if (loading_display) |ld| {
                if (ld.message()) |text| {
                    const line = std.fmt.allocPrint(arena, "{s} {s}", .{ ld.glyph(), text }) catch return error.OutOfMemory;
                    _ = NetworkDialogRenderer.drawCleanText(win, inner_x, win.height - 3, line, inner_w, theme.border_dialog, bg, true);
                }
            }
            const busy = if (loading_display) |ld| ld.isActive() else false;
            const footer_text = if (busy) "Processing...  Esc cancel" else "Enter/y confirm   Esc/n cancel";
            const footer_fg = if (busy) theme.text_secondary else theme.danger;
            _ = NetworkDialogRenderer.drawCleanText(win, inner_x, win.height - 2, footer_text, inner_w, footer_fg, bg, !busy);
        } else if (win.height >= 6) {
            if (loading_display != null and loading_display.?.message() != null) {
                const ld = loading_display.?;
                const line = std.fmt.allocPrint(arena, "{s} {s}", .{ ld.glyph(), ld.message().? }) catch return error.OutOfMemory;
                _ = NetworkDialogRenderer.drawCleanText(win, inner_x, win.height - 2, line, inner_w, theme.border_dialog, bg, true);
            } else {
                _ = NetworkDialogRenderer.drawCleanText(win, inner_x, win.height - 2, "Enter/y confirm   Esc/n cancel", inner_w, theme.danger, bg, true);
            }
        }
    }

    pub fn layer(self: *SessionDialogs, kind: tui.focus.DialogKind) tui.focus.DialogLayer {
        return switch (kind) {
            .approvals => if (self.pending_quick_host != null) .confirm else .root,
            .network => if (self.network) |*dialog| switch (dialog.layer) {
                .root => .root,
                .sub_form => .sub_form,
                .confirm => .confirm,
            } else .root,
            else => .root,
        };
    }

    pub fn escapeSublayer(self: *SessionDialogs, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        _ = host;
        switch (kind) {
            .approvals => {
                if (self.approvals_job) |job| job.detached = true;
                self.clearQuick();
            },
            .network => {
                if (self.network_job) |job| job.detached = true;
                if (self.network) |*dialog| dialog.cancelSublayer();
            },
            else => {},
        }
    }

    pub fn plainChar(vkey: vaxis.Key) ?u8 {
        if (vkey.mods.ctrl or vkey.mods.alt or vkey.mods.super or vkey.mods.meta) return null;
        if (vkey.text) |text| {
            if (text.len == 1 and text[0] >= 0x20 and text[0] < 0x7f) return text[0];
        }
        if (vkey.mods.shift) {
            if (vkey.shifted_codepoint) |shifted| {
                if (shifted >= 0x20 and shifted < 0x7f) return @intCast(shifted);
            }
            if (vkey.codepoint >= 'a' and vkey.codepoint <= 'z') {
                return std.ascii.toUpper(@intCast(vkey.codepoint));
            }
        }
        if (vkey.codepoint >= 0x20 and vkey.codepoint < 0x7f) return @intCast(vkey.codepoint);
        return null;
    }

    pub fn mapKey(vkey: vaxis.Key) ?Key {
        if (vkey.codepoint == vaxis.Key.up) return .up;
        if (vkey.codepoint == vaxis.Key.down) return .down;
        if (vkey.codepoint == vaxis.Key.page_up) return .page_up;
        if (vkey.codepoint == vaxis.Key.page_down) return .page_down;
        if (vkey.codepoint == vaxis.Key.left) return .left;
        if (vkey.codepoint == vaxis.Key.right) return .right;
        if (vkey.codepoint == vaxis.Key.tab) return if (vkey.mods.shift) .shift_tab else .tab;
        if (vkey.codepoint == vaxis.Key.escape) return .escape;
        if (vkey.codepoint == vaxis.Key.enter or vkey.codepoint == vaxis.Key.kp_enter) return .enter;
        if (vkey.codepoint == vaxis.Key.backspace) return .backspace;
        if (vkey.codepoint == vaxis.Key.space) return .space;
        if (plainChar(vkey)) |ch| return .{ .char = ch };
        return null;
    }

    pub fn mapNotifsKey(vkey: vaxis.Key) ?notifs_dialog.Key {
        if (vkey.codepoint == vaxis.Key.up) return .up;
        if (vkey.codepoint == vaxis.Key.down) return .down;
        if (vkey.codepoint == vaxis.Key.page_up) return .page_up;
        if (vkey.codepoint == vaxis.Key.page_down) return .page_down;
        if (vkey.codepoint == vaxis.Key.left) return .left;
        if (vkey.codepoint == vaxis.Key.right) return .right;
        if (vkey.codepoint == vaxis.Key.tab) return if (vkey.mods.shift) .shift_tab else .tab;
        if (vkey.codepoint == vaxis.Key.escape) return .escape;
        if (vkey.codepoint == vaxis.Key.enter or vkey.codepoint == vaxis.Key.kp_enter) return .enter;
        if (vkey.codepoint == vaxis.Key.backspace) return .backspace;
        if (vkey.codepoint == vaxis.Key.space) return .space;
        if (plainChar(vkey)) |ch| return .{ .char = ch };
        return null;
    }

    const provider_vtable = tui.session.DialogProvider.VTable{
        .open = openVtable,
        .close = closeVtable,
        .key = keyVtable,
        .paste = pasteVtable,
        .event = eventVtable,
        .draw = drawVtable,
        .layer = layerVtable,
        .escapeSublayer = escapeVtable,
        .tick = tickVtable,
        .shutdown = shutdownVtable,
    };

    pub fn openVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        const self: *SessionDialogs = @ptrCast(@alignCast(ctx.?));
        self.open(host, kind);
    }
    pub fn closeVtable(ctx: ?*anyopaque, kind: tui.focus.DialogKind) void {
        const self: *SessionDialogs = @ptrCast(@alignCast(ctx.?));
        self.close(kind);
    }
    pub fn keyVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, vkey: vaxis.Key) void {
        const self: *SessionDialogs = @ptrCast(@alignCast(ctx.?));
        self.key(host, kind, vkey);
    }
    pub fn pasteVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, text: []const u8) void {
        const self: *SessionDialogs = @ptrCast(@alignCast(ctx.?));
        self.paste(host, kind, text);
    }
    pub fn eventVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, ev: *const sandbox.backend.Event) void {
        const self: *SessionDialogs = @ptrCast(@alignCast(ctx.?));
        self.event(host, ev);
    }
    pub fn drawVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, win: vaxis.Window, kind: tui.focus.DialogKind) bool {
        const self: *SessionDialogs = @ptrCast(@alignCast(ctx.?));
        return self.draw(host, win, kind);
    }
    pub fn layerVtable(ctx: ?*anyopaque, kind: tui.focus.DialogKind) tui.focus.DialogLayer {
        const self: *SessionDialogs = @ptrCast(@alignCast(ctx.?));
        return self.layer(kind);
    }
    pub fn escapeVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        const self: *SessionDialogs = @ptrCast(@alignCast(ctx.?));
        self.escapeSublayer(host, kind);
    }
    pub fn tickVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost) void {
        const self: *SessionDialogs = @ptrCast(@alignCast(ctx.?));
        self.tick(host);
    }
    pub fn shutdownVtable(ctx: ?*anyopaque) void {
        const self: *SessionDialogs = @ptrCast(@alignCast(ctx.?));
        self.shutdown();
    }
};
