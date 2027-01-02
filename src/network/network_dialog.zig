const std = @import("std");
const security = @import("security");
const sandbox = @import("sandbox");
const tui = @import("tui");
const vaxis = @import("vaxis");
const policy = @import("policy.zig");
const approvals = @import("approvals.zig");
const notifications = @import("notifications.zig");
const notifs_dialog = @import("notifs_dialog.zig");

/// Focused section inside the Network modal dialog.
pub const Section = enum { connections, rules, approvals };

/// Connection log filter cycled with `f`.
pub const ConnectionFilter = enum { all, blocked, allowed };

/// Nested modal layer inside the Network dialog.
pub const Layer = enum { root, sub_form, confirm };

/// Confirmation modal kind.
pub const ConfirmKind = enum { conflict, remove_rule };

/// Normalized key input for the Network dialog state machine.
pub const Key = union(enum) {
    up,
    down,
    page_up,
    page_down,
    left,
    right,
    tab,
    shift_tab,
    escape,
    enter,
    backspace,
    space,
    char: u8,
};

/// Explicit error set for Network dialog operations.
pub const Error = policy.Error || approvals.Error;

const RequestOutcome = enum { completed, prompted, failed };

fn scrollStart(selected: usize, total: usize, rows: usize) usize {
    if (rows == 0 or total <= rows) return 0;
    if (selected >= rows) return @min(selected - rows + 1, total - rows);
    return 0;
}

fn decisionWord(decision: sandbox.backend.Decision) []const u8 {
    return switch (decision) {
        .allow => "allow",
        .deny => "deny",
    };
}

fn filterWord(filter: ConnectionFilter) []const u8 {
    return switch (filter) {
        .all => "All",
        .blocked => "Blocked",
        .allowed => "Allowed",
    };
}

fn scopeWord(scope: policy.RuleScope) []const u8 {
    return switch (scope) {
        .sandbox => "sandbox",
        .global => "global",
        .org => "org",
        .kit => "kit",
    };
}

fn validationMessage(err: anyerror) []const u8 {
    return switch (err) {
        error.Empty => "invalid hostname: empty",
        error.InitialHyphen => "invalid hostname: initial hyphen",
        error.ControlCharacter => "invalid hostname: control character",
        error.Whitespace => "invalid hostname: whitespace",
        error.InvalidHostname => "invalid hostname",
        error.InvalidSandboxName => "invalid sandbox name",
        else => "invalid input",
    };
}

/// Network policy management modal dialog state machine (`NET-POL-001`).
/// @implements(NET-POL-001#274ac75d)
/// @implements(NET-POL-001.I4#a3e5e0fb)
/// @implements(NET-POL-001.I8#e9c74b12)
/// @implements(NET-POL-001.I9#24810f6b)
/// @implements(TUI-NAV-001.I7#ac3ac8ac)
/// @implements(TUI-NAV-001.I8#020bb9bb)
/// @implements(NET-POL-001.I5#5f8c6eb9)
/// @implements(NET-POL-001.I6#0650faca)
/// @implements(NET-POL-001.I7#f2e474de)
/// @implements(NET-POL-001.E1#49fd0345)
/// @implements(NET-POL-001.E2#7acc63a5)
pub const NetworkDialog = struct {
    allocator: std.mem.Allocator,
    sandbox_name: []u8,
    connections: []sandbox.backend.NetworkLogEntry = &.{},
    rules: []sandbox.backend.PolicyRule = &.{},
    checked_hosts: std.ArrayListUnmanaged([]u8) = .empty,
    approvals: approvals.ApprovalStore,
    section: Section = .connections,
    filter: ConnectionFilter = .all,
    selected_connection: usize = 0,
    selected_rule: usize = 0,
    layer: Layer = .root,
    manual_mode: sandbox.backend.Decision = .allow,
    manual_buf: [512]u8 = @splat(0),
    manual_len: usize = 0,
    error_text: ?[]u8 = null,
    notice_text: ?[]u8 = null,
    success_text: ?[]u8 = null,
    pending_kind: ?ConfirmKind = null,
    pending_host: ?[]u8 = null,
    pending_decision: sandbox.backend.Decision = .allow,
    pending_rule: ?*const sandbox.backend.PolicyRule = null,
    pending_opposite: std.ArrayListUnmanaged(*const sandbox.backend.PolicyRule) = .empty,
    pending_fallback_resource: bool = false,
    pending_conflict_message: ?[]u8 = null,
    status_bar: ?*tui.status_bar.StatusBarState = null,
    osc2: ?*tui.osc2.Osc2Controller = null,
    unread_count: u32 = 0,
    loading: tui.loader.Display = .{},
    visible_rows: usize = 1,

    /// Initialize an empty Network dialog for `sandbox_name`.
    pub fn init(allocator: std.mem.Allocator, sandbox_name: []const u8) Error!NetworkDialog {
        const owned = allocator.dupe(u8, sandbox_name) catch return error.OutOfMemory;
        errdefer allocator.free(owned);
        const store = try approvals.ApprovalStore.init(allocator, sandbox_name);
        return .{
            .allocator = allocator,
            .sandbox_name = owned,
            .approvals = store,
        };
    }

    /// Release all owned connection, rule, approval and feedback memory.
    pub fn deinit(self: *NetworkDialog) void {
        self.freeConnections();
        self.freeCheckedHosts();
        self.freeRules();
        self.clearPending();
        self.clearFeedback();
        self.approvals.deinit();
        self.allocator.free(self.sandbox_name);
        self.* = undefined;
    }

    fn freeConnections(self: *NetworkDialog) void {
        const old = self.connections;
        self.connections = &.{};
        sandbox.backend.freeItems(sandbox.backend.NetworkLogEntry, self.allocator, old);
    }

    fn freeCheckedHosts(self: *NetworkDialog) void {
        for (self.checked_hosts.items) |host| self.allocator.free(host);
        self.checked_hosts.deinit(self.allocator);
        self.checked_hosts = .empty;
    }

    fn freeRules(self: *NetworkDialog) void {
        // Pending confirmation pointers reference elements of `self.rules`; clear
        // them (and leave confirm layer) before freeing to prevent dangling pointers.
        self.clearPending();
        if (self.layer == .confirm) self.layer = .root;
        const old = self.rules;
        self.rules = &.{};
        sandbox.backend.freeItems(sandbox.backend.PolicyRule, self.allocator, old);
    }

    /// Count of blocked connection log entries currently shown for the active sandbox.
    pub fn blockedHostCount(self: *const NetworkDialog) u32 {
        var count: u32 = 0;
        for (self.connections) |entry| {
            if (entry.decision == .deny) count +|= 1;
        }
        return count;
    }

    fn clearPending(self: *NetworkDialog) void {
        if (self.pending_host) |host| self.allocator.free(host);
        self.pending_host = null;
        if (self.pending_conflict_message) |message| self.allocator.free(message);
        self.pending_conflict_message = null;
        self.pending_opposite.deinit(self.allocator);
        self.pending_opposite = .empty;
        self.pending_kind = null;
        self.pending_rule = null;
        self.pending_fallback_resource = false;
    }

    fn clearFeedback(self: *NetworkDialog) void {
        if (self.error_text) |text| self.allocator.free(text);
        if (self.notice_text) |text| self.allocator.free(text);
        if (self.success_text) |text| self.allocator.free(text);
        self.error_text = null;
        self.notice_text = null;
        self.success_text = null;
    }

    fn setError(self: *NetworkDialog, text: []const u8) Error!void {
        const clean = security.display.sanitizeUiText(self.allocator, text) catch return error.OutOfMemory;
        if (self.error_text) |old| self.allocator.free(old);
        if (self.notice_text) |old| {
            self.allocator.free(old);
            self.notice_text = null;
        }
        if (self.success_text) |old| {
            self.allocator.free(old);
            self.success_text = null;
        }
        self.error_text = clean;
    }

    fn setSuccess(self: *NetworkDialog, text: []const u8) Error!void {
        const clean = security.display.sanitizeUiText(self.allocator, text) catch return error.OutOfMemory;
        if (self.error_text) |old| {
            self.allocator.free(old);
            self.error_text = null;
        }
        if (self.notice_text) |old| {
            self.allocator.free(old);
            self.notice_text = null;
        }
        if (self.success_text) |old| self.allocator.free(old);
        self.success_text = clean;
    }

    fn setDecisionSuccess(self: *NetworkDialog, decision: sandbox.backend.Decision, host: []const u8) Error!void {
        const clean_host = security.display.sanitizeUiText(self.allocator, host) catch return error.OutOfMemory;
        defer self.allocator.free(clean_host);
        const raw = std.fmt.allocPrint(
            self.allocator,
            "\u{2713} {s} {s}",
            .{ if (decision == .allow) "Allowed" else "Denied", clean_host },
        ) catch return error.OutOfMemory;
        defer self.allocator.free(raw);
        try self.setSuccess(raw);
    }

    fn setBatchFeedback(
        self: *NetworkDialog,
        success_raw: ?[]const u8,
        error_raw: ?[]const u8,
        notice_raw: ?[]const u8,
    ) Error!void {
        var clean_success: ?[]u8 = null;
        errdefer if (clean_success) |text| self.allocator.free(text);
        if (success_raw) |text| {
            clean_success = security.display.sanitizeUiText(self.allocator, text) catch return error.OutOfMemory;
        }
        var clean_error: ?[]u8 = null;
        errdefer if (clean_error) |text| self.allocator.free(text);
        if (error_raw) |text| {
            clean_error = security.display.sanitizeUiText(self.allocator, text) catch return error.OutOfMemory;
        }
        var clean_notice: ?[]u8 = null;
        errdefer if (clean_notice) |text| self.allocator.free(text);
        if (notice_raw) |text| {
            clean_notice = security.display.sanitizeUiText(self.allocator, text) catch return error.OutOfMemory;
        }
        self.clearFeedback();
        self.success_text = clean_success;
        self.error_text = clean_error;
        self.notice_text = clean_notice;
    }

    fn setBackendError(self: *NetworkDialog, prefix: []const u8, be: *const sandbox.backend.BackendError) Error!void {
        const stderr = be.sanitizedStderr();
        const raw = if (stderr.len > 0)
            std.fmt.allocPrint(self.allocator, "{s}: {s}: {s}", .{ prefix, be.summary(), stderr }) catch return error.OutOfMemory
        else
            std.fmt.allocPrint(self.allocator, "{s}: {s}", .{ prefix, be.summary() }) catch return error.OutOfMemory;
        defer self.allocator.free(raw);
        try self.setError(raw);
    }

    fn setErrorFmt(self: *NetworkDialog, comptime fmt: []const u8, args: anytype) Error!void {
        const raw = std.fmt.allocPrint(self.allocator, fmt, args) catch return error.OutOfMemory;
        defer self.allocator.free(raw);
        try self.setError(raw);
    }

    /// Sanitized inline error currently displayed, if any.
    pub fn inlineError(self: *const NetworkDialog) ?[]const u8 {
        if (self.error_text) |text| return text;
        return self.approvals.inlineError();
    }

    /// Sanitized inline notice currently displayed, if any.
    pub fn notice(self: *const NetworkDialog) ?[]const u8 {
        if (self.notice_text) |text| return text;
        return self.approvals.notice();
    }

    /// Sanitized green success/status feedback currently displayed, if any.
    pub fn success(self: *const NetworkDialog) ?[]const u8 {
        if (self.success_text) |text| return text;
        return self.approvals.success();
    }

    /// Attach optional TUI counter holders.
    pub fn attachTui(
        self: *NetworkDialog,
        status_bar: ?*tui.status_bar.StatusBarState,
        osc2: ?*tui.osc2.Osc2Controller,
        unread_count: u32,
    ) void {
        self.status_bar = status_bar;
        self.osc2 = osc2;
        self.unread_count = unread_count;
    }

    fn syncTuiCounters(self: *NetworkDialog) void {
        if (self.status_bar) |bar| self.approvals.applyToStatusBar(bar);
        if (self.osc2) |osc| self.approvals.applyToOsc2(osc, self.unread_count);
    }

    fn clampConnections(self: *NetworkDialog) void {
        const count = self.connectionCount();
        if (count == 0) {
            self.selected_connection = 0;
        } else if (self.selected_connection >= count) {
            self.selected_connection = count - 1;
        }
    }

    fn clampRules(self: *NetworkDialog) void {
        if (self.rules.len == 0) {
            self.selected_rule = 0;
        } else if (self.selected_rule >= self.rules.len) {
            self.selected_rule = self.rules.len - 1;
        }
    }

    /// True when `host` has a checklist mark in the Connections tab.
    pub fn isHostChecked(self: *const NetworkDialog, host: []const u8) bool {
        for (self.checked_hosts.items) |checked| {
            if (std.mem.eql(u8, checked, host)) return true;
        }
        return false;
    }

    /// Number of connection hosts currently marked.
    pub fn checkedHostCount(self: *const NetworkDialog) usize {
        return self.checked_hosts.items.len;
    }

    fn removeCheckedHost(self: *NetworkDialog, host: []const u8) bool {
        for (self.checked_hosts.items, 0..) |checked, index| {
            if (std.mem.eql(u8, checked, host)) {
                _ = self.checked_hosts.orderedRemove(index);
                self.allocator.free(checked);
                return true;
            }
        }
        return false;
    }

    fn addCheckedHost(self: *NetworkDialog, host: []const u8) Error!void {
        if (self.isHostChecked(host)) return;
        const copy = self.allocator.dupe(u8, host) catch return error.OutOfMemory;
        errdefer self.allocator.free(copy);
        self.checked_hosts.append(self.allocator, copy) catch return error.OutOfMemory;
    }

    fn pruneCheckedHosts(self: *NetworkDialog) void {
        var write: usize = 0;
        for (self.checked_hosts.items) |host| {
            var keep = false;
            for (self.connections) |entry| {
                if (std.mem.eql(u8, entry.host, host)) {
                    keep = true;
                    break;
                }
            }
            if (keep) {
                self.checked_hosts.items[write] = host;
                write += 1;
            } else {
                self.allocator.free(host);
            }
        }
        self.checked_hosts.items.len = write;
    }

    /// Space: toggle the checklist mark on the focused connection row.
    pub fn toggleCheckedConnection(self: *NetworkDialog) Error!void {
        const entry = self.selectedConnection() orelse return;
        if (self.removeCheckedHost(entry.host)) return;
        try self.addCheckedHost(entry.host);
    }

    /// Shift+A: toggle marks across all currently visible filtered connections.
    pub fn toggleCheckAllConnections(self: *NetworkDialog) Error!void {
        const visible = self.connectionCount();
        if (visible == 0) return;
        var all_checked = true;
        for (0..visible) |index| {
            const entry = self.connectionAt(index) orelse continue;
            if (!self.isHostChecked(entry.host)) {
                all_checked = false;
                break;
            }
        }
        if (all_checked) {
            for (0..visible) |index| {
                const entry = self.connectionAt(index) orelse continue;
                _ = self.removeCheckedHost(entry.host);
            }
            return;
        }
        var missing: usize = 0;
        for (0..visible) |index| {
            const entry = self.connectionAt(index) orelse continue;
            if (self.isHostChecked(entry.host)) continue;
            var already_counted = false;
            for (0..index) |prior| {
                const prior_entry = self.connectionAt(prior) orelse continue;
                if (std.mem.eql(u8, prior_entry.host, entry.host) and !self.isHostChecked(entry.host)) {
                    already_counted = true;
                    break;
                }
            }
            if (!already_counted) missing += 1;
        }
        self.checked_hosts.ensureUnusedCapacity(self.allocator, missing) catch return error.OutOfMemory;
        const start_len = self.checked_hosts.items.len;
        for (0..visible) |index| {
            const entry = self.connectionAt(index) orelse continue;
            if (self.isHostChecked(entry.host)) continue;
            const copy = self.allocator.dupe(u8, entry.host) catch {
                while (self.checked_hosts.items.len > start_len) {
                    const popped = self.checked_hosts.pop().?;
                    self.allocator.free(popped);
                }
                return error.OutOfMemory;
            };
            self.checked_hosts.appendAssumeCapacity(copy);
        }
    }

    fn freeTargetHosts(self: *NetworkDialog, hosts: *std.ArrayListUnmanaged([]u8)) void {
        for (hosts.items) |host| self.allocator.free(host);
        hosts.deinit(self.allocator);
        hosts.* = .empty;
    }

    fn collectVisibleCheckedTargets(self: *NetworkDialog) Error!std.ArrayListUnmanaged([]u8) {
        var targets: std.ArrayListUnmanaged([]u8) = .empty;
        errdefer self.freeTargetHosts(&targets);
        const visible = self.connectionCount();
        for (0..visible) |index| {
            const entry = self.connectionAt(index) orelse continue;
            if (!self.isHostChecked(entry.host)) continue;
            var duplicate = false;
            for (targets.items) |existing| {
                if (std.mem.eql(u8, existing, entry.host)) {
                    duplicate = true;
                    break;
                }
            }
            if (duplicate) continue;
            const copy = self.allocator.dupe(u8, entry.host) catch return error.OutOfMemory;
            targets.append(self.allocator, copy) catch {
                self.allocator.free(copy);
                return error.OutOfMemory;
            };
        }
        return targets;
    }

    fn replaceConnectionsFromOwned(self: *NetworkDialog, owned: []sandbox.backend.NetworkLogEntry) void {
        self.freeConnections();
        self.connections = owned;
        self.clampConnections();
        self.pruneCheckedHosts();
    }

    /// Apply a live blocked-connection event to the connection list without
    /// waiting for a full backend refresh.
    /// @implements(NET-APR-002.I2#ba7a5fd9)
    fn applyLiveBlockedEvent(
        self: *NetworkDialog,
        raw_host: []const u8,
        count: ?u64,
        reason: ?[]const u8,
    ) Error!void {
        var cleaned_reason: ?[]u8 = null;
        defer if (cleaned_reason) |value| self.allocator.free(value);

        const raw_clean = security.display.sanitizeUiText(self.allocator, raw_host) catch return error.OutOfMemory;
        defer self.allocator.free(raw_clean);
        const host = if (raw_clean.len == 0) "<unknown>" else raw_clean;

        if (reason) |raw_reason| {
            cleaned_reason = security.display.sanitizeUiText(self.allocator, raw_reason) catch return error.OutOfMemory;
        }

        const next_count = if (count) |reported| @max(reported, 1) else 1;
        const host_key = sandbox.resync.normalizeBaselineHost(host);

        for (self.connections) |*entry| {
            const entry_key = sandbox.resync.normalizeBaselineHost(entry.host);
            if (!std.mem.eql(u8, entry_key, host_key)) continue;
            entry.decision = .deny;
            entry.count = @max(entry.count +| 1, next_count);
            if (cleaned_reason) |text| {
                const copy = self.allocator.dupe(u8, text) catch return error.OutOfMemory;
                if (entry.reason) |old| self.allocator.free(old);
                entry.reason = copy;
            }
            return;
        }

        const host_copy = self.allocator.dupe(u8, host) catch return error.OutOfMemory;
        errdefer self.allocator.free(host_copy);
        var reason_copy: ?[]u8 = null;
        errdefer if (reason_copy) |value| self.allocator.free(value);
        if (cleaned_reason) |text| {
            reason_copy = self.allocator.dupe(u8, text) catch return error.OutOfMemory;
        }

        const old_len = self.connections.len;
        const grown = self.allocator.alloc(sandbox.backend.NetworkLogEntry, old_len + 1) catch return error.OutOfMemory;
        if (old_len > 0) {
            @memcpy(grown[0..old_len], self.connections);
        }
        grown[old_len] = .{
            .host = host_copy,
            .decision = .deny,
            .reason = reason_copy,
            .count = next_count,
        };
        if (old_len > 0) self.allocator.free(self.connections);
        self.connections = grown;
        self.clampConnections();
    }

    /// Refresh connection log, active rules and open approvals from `backend`.
    /// @implements(NET-POL-001.I7#f2e474de)
    pub fn refreshFromBackend(self: *NetworkDialog, backend: sandbox.backend.SbxBackend) Error!void {
        self.clearFeedback();
        var failed = false;

        switch (backend.loadNetworkLog(self.allocator, self.sandbox_name)) {
            .ok => |items| {
                self.freeConnections();
                self.connections = items;
                self.clampConnections();
                self.pruneCheckedHosts();
            },
            .err => |be_val| {
                var be = be_val;
                defer be.deinit(self.allocator);
                try self.setBackendError("policy log failed", &be);
                failed = true;
            },
        }

        switch (backend.listPolicies(self.allocator, self.sandbox_name)) {
            .ok => |items| {
                self.freeRules();
                self.rules = items;
                self.clampRules();
            },
            .err => |be_val| {
                var be = be_val;
                defer be.deinit(self.allocator);
                try self.setBackendError("policy ls failed", &be);
                failed = true;
            },
        }

        self.approvals.loadFromBackend(backend) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => failed = true,
        };
        if (failed) return error.BackendFailed;
    }

    /// Alias for entry refresh (`NET-POL-001.I7`).
    pub fn loadFromBackend(self: *NetworkDialog, backend: sandbox.backend.SbxBackend) Error!void {
        try self.refreshFromBackend(backend);
    }

    fn safeRefresh(self: *NetworkDialog, backend: sandbox.backend.SbxBackend) Error!void {
        self.refreshFromBackend(backend) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {},
        };
    }

    /// Number of connection rows passing the current filter.
    pub fn connectionCount(self: *const NetworkDialog) usize {
        var count: usize = 0;
        for (self.connections) |entry| {
            if (matchesFilter(self.filter, entry.decision)) count += 1;
        }
        return count;
    }

    /// Connection row at filtered index `index`, or null.
    pub fn connectionAt(self: *const NetworkDialog, index: usize) ?*const sandbox.backend.NetworkLogEntry {
        var seen: usize = 0;
        for (self.connections) |*entry| {
            if (!matchesFilter(self.filter, entry.decision)) continue;
            if (seen == index) return entry;
            seen += 1;
        }
        return null;
    }

    /// Currently selected filtered connection row, or null.
    pub fn selectedConnection(self: *const NetworkDialog) ?*const sandbox.backend.NetworkLogEntry {
        return self.connectionAt(self.selected_connection);
    }

    /// Currently selected rule row, or null.
    pub fn selectedRule(self: *const NetworkDialog) ?*const sandbox.backend.PolicyRule {
        if (self.selected_rule >= self.rules.len) return null;
        return &self.rules[self.selected_rule];
    }

    /// Page size for PageUp/PageDown: `max(1, visible_rows - 1)`.
    pub fn pageSize(self: *const NetworkDialog) usize {
        if (self.visible_rows <= 1) return 1;
        return self.visible_rows - 1;
    }

    fn matchesFilter(filter: ConnectionFilter, decision: sandbox.backend.Decision) bool {
        return switch (filter) {
            .all => true,
            .blocked => decision == .deny,
            .allowed => decision == .allow,
        };
    }

    /// Handle one normalized key. Rejects non-host origins at the very top.
    pub fn handleKey(
        self: *NetworkDialog,
        key: Key,
        origin: security.authz.Origin,
        backend: sandbox.backend.SbxBackend,
    ) Error!void {
        if (origin != .host_user_key) return error.ExplicitHostUserActionRequired;
        switch (self.layer) {
            .root => try self.handleRootKey(key, backend, origin),
            .sub_form => try self.handleSubFormKey(key, backend, origin),
            .confirm => try self.handleConfirmKey(key, backend, origin),
        }
    }

    fn handleRootKey(
        self: *NetworkDialog,
        key: Key,
        backend: sandbox.backend.SbxBackend,
        origin: security.authz.Origin,
    ) Error!void {
        switch (key) {
            .tab => {
                self.section = switch (self.section) {
                    .connections => .rules,
                    .rules => .approvals,
                    .approvals => .connections,
                };
                self.clearFeedback();
                return;
            },
            .shift_tab => {
                self.section = switch (self.section) {
                    .connections => .approvals,
                    .approvals => .rules,
                    .rules => .connections,
                };
                self.clearFeedback();
                return;
            },
            .escape, .left, .right, .backspace, .up, .down, .page_up, .page_down => {},
            .enter => {
                if (self.section == .approvals) try self.approveSelected(backend, origin);
                return;
            },
            .space => {
                switch (self.section) {
                    .connections => try self.toggleCheckedConnection(),
                    .approvals => try self.approvals.toggleCheckedSelected(),
                    .rules => {},
                }
                return;
            },
            .char => |ch| {
                switch (ch) {
                    ' ' => {
                        switch (self.section) {
                            .connections => try self.toggleCheckedConnection(),
                            .approvals => try self.approvals.toggleCheckedSelected(),
                            .rules => {},
                        }
                        return;
                    },
                    'A' => {
                        switch (self.section) {
                            .connections => try self.toggleCheckAllConnections(),
                            .approvals => try self.approvals.toggleCheckAll(),
                            .rules => {},
                        }
                        return;
                    },
                    'f' => {
                        self.filter = switch (self.filter) {
                            .all => .blocked,
                            .blocked => .allowed,
                            .allowed => .all,
                        };
                        self.clampConnections();
                        return;
                    },
                    'j' => {
                        self.moveSelectionDown();
                        return;
                    },
                    'k' => {
                        self.moveSelectionUp();
                        return;
                    },
                    'a' => {
                        if (self.section == .connections) {
                            if (self.checked_hosts.items.len > 0) {
                                try self.batchDecision(backend, .allow, origin);
                            } else if (self.selectedConnection()) |entry| {
                                const host_copy = self.allocator.dupe(u8, entry.host) catch return error.OutOfMemory;
                                defer self.allocator.free(host_copy);
                                const outcome = try self.requestDecision(backend, host_copy, .allow, origin);
                                if (outcome == .completed) try self.setDecisionSuccess(.allow, host_copy);
                            }
                        }
                        return;
                    },
                    'b' => {
                        if (self.section == .connections) {
                            if (self.checked_hosts.items.len > 0) {
                                try self.batchDecision(backend, .deny, origin);
                            } else if (self.selectedConnection()) |entry| {
                                const host_copy = self.allocator.dupe(u8, entry.host) catch return error.OutOfMemory;
                                defer self.allocator.free(host_copy);
                                const outcome = try self.requestDecision(backend, host_copy, .deny, origin);
                                if (outcome == .completed) try self.setDecisionSuccess(.deny, host_copy);
                            }
                        }
                        return;
                    },
                    'm' => {
                        self.layer = .sub_form;
                        self.manual_mode = .allow;
                        self.manual_len = 0;
                        @memset(&self.manual_buf, 0);
                        self.clearFeedback();
                        return;
                    },
                    'r' => {
                        if (self.section == .rules) try self.promptRemoveSelectedRule();
                        return;
                    },
                    'y' => {
                        if (self.section == .approvals) try self.approveSelected(backend, origin);
                        return;
                    },
                    'x' => {
                        if (self.section == .approvals) try self.dismissSelectedApproval(backend, origin);
                        return;
                    },
                    else => return,
                }
            },
        }

        switch (key) {
            .up => self.moveSelectionUp(),
            .down => self.moveSelectionDown(),
            .page_up => self.moveSelectionPage(false),
            .page_down => self.moveSelectionPage(true),
            .left => {
                if (self.section == .approvals) self.approvals.cycleGrantPrev();
            },
            .right => {
                if (self.section == .approvals) self.approvals.cycleGrantNext();
            },
            else => {},
        }
    }

    fn approveSelected(
        self: *NetworkDialog,
        backend: sandbox.backend.SbxBackend,
        origin: security.authz.Origin,
    ) Error!void {
        const outcome = try self.approvals.approveBatch(backend, origin);
        if (outcome.succeeded > 0) {
            _ = self.approvals.consumeCounterUpdate();
            self.syncTuiCounters();
        }
    }

    fn dismissSelectedApproval(
        self: *NetworkDialog,
        backend: sandbox.backend.SbxBackend,
        origin: security.authz.Origin,
    ) Error!void {
        const outcome = try self.approvals.dismissBatch(backend, origin);
        if (outcome.succeeded > 0) {
            _ = self.approvals.consumeCounterUpdate();
            self.syncTuiCounters();
        }
    }

    fn moveSelectionDown(self: *NetworkDialog) void {
        switch (self.section) {
            .connections => {
                const count = self.connectionCount();
                if (count > 0 and self.selected_connection + 1 < count) self.selected_connection += 1;
            },
            .rules => {
                if (self.selected_rule + 1 < self.rules.len) self.selected_rule += 1;
            },
            .approvals => self.approvals.moveDown(),
        }
    }

    fn moveSelectionUp(self: *NetworkDialog) void {
        switch (self.section) {
            .connections => {
                if (self.selected_connection > 0) self.selected_connection -= 1;
            },
            .rules => {
                if (self.selected_rule > 0) self.selected_rule -= 1;
            },
            .approvals => self.approvals.moveUp(),
        }
    }

    fn moveSelectionPage(self: *NetworkDialog, forward: bool) void {
        const step = self.pageSize();
        const delta: isize = if (forward) @intCast(step) else -@as(isize, @intCast(step));
        switch (self.section) {
            .connections => {
                const count = self.connectionCount();
                if (count == 0) {
                    self.selected_connection = 0;
                } else {
                    const last: isize = @intCast(count - 1);
                    const current: isize = @intCast(self.selected_connection);
                    self.selected_connection = @intCast(std.math.clamp(current + delta, 0, last));
                }
            },
            .rules => {
                if (self.rules.len == 0) {
                    self.selected_rule = 0;
                } else {
                    const last: isize = @intCast(self.rules.len - 1);
                    const current: isize = @intCast(self.selected_rule);
                    self.selected_rule = @intCast(std.math.clamp(current + delta, 0, last));
                }
            },
            .approvals => self.approvals.moveBy(delta),
        }
    }

    fn handleSubFormKey(
        self: *NetworkDialog,
        key: Key,
        backend: sandbox.backend.SbxBackend,
        origin: security.authz.Origin,
    ) Error!void {
        switch (key) {
            .tab, .shift_tab => {
                self.manual_mode = if (self.manual_mode == .allow) .deny else .allow;
                self.clearFeedback();
            },
            .escape => self.cancelSublayer(),
            .backspace => {
                if (self.manual_len > 0) {
                    var index = self.manual_len - 1;
                    while (index > 0 and (self.manual_buf[index] & 0xC0) == 0x80) : (index -= 1) {}
                    @memset(self.manual_buf[index..self.manual_len], 0);
                    self.manual_len = index;
                }
            },
            .enter => {
                self.clearFeedback();
                const host = self.manual_buf[0..self.manual_len];
                security.input.validateHostname(host) catch |err| {
                    try self.setError(validationMessage(err));
                    return;
                };
                const outcome = try self.requestDecision(backend, host, self.manual_mode, origin);
                if (outcome == .completed) {
                    try self.setDecisionSuccess(self.manual_mode, host);
                    self.layer = .root;
                    self.manual_len = 0;
                    @memset(&self.manual_buf, 0);
                }
            },
            .char => |ch| {
                if (ch >= 0x20 and ch < 0x7f and self.manual_len < self.manual_buf.len - 1) {
                    self.manual_buf[self.manual_len] = ch;
                    self.manual_len += 1;
                    self.manual_buf[self.manual_len] = 0;
                }
            },
            .up, .down, .page_up, .page_down, .left, .right, .space => {},
        }
    }

    fn applyOperationError(self: *NetworkDialog, err: anyerror, backend_message: ?[]const u8) Error!void {
        switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.ExplicitHostUserActionRequired => return error.ExplicitHostUserActionRequired,
            error.NonRemovableRule => try self.setError("refused: rule is not a removable sandbox network rule"),
            error.InvalidRuleId => try self.setError("invalid rule identifier"),
            error.Conflict => try self.setError("conflict: opposite sandbox rule still exists"),
            error.BackendFailed => {
                if (backend_message) |message| {
                    try self.setErrorFmt("backend operation failed: {s}", .{message});
                } else {
                    try self.setError("backend operation failed");
                }
            },
            else => try self.setError(validationMessage(err)),
        }
    }

    fn handleConfirmKey(
        self: *NetworkDialog,
        key: Key,
        backend: sandbox.backend.SbxBackend,
        origin: security.authz.Origin,
    ) Error!void {
        const confirm = switch (key) {
            .enter => true,
            .escape => false,
            .char => |ch| switch (ch) {
                'y', 'Y' => true,
                'n', 'N', 'q' => false,
                else => return,
            },
            else => return,
        };
        if (!confirm) {
            self.cancelSublayer();
            return;
        }
        const kind = self.pending_kind orelse {
            self.cancelSublayer();
            return;
        };
        var backend_message: ?[]u8 = null;
        defer if (backend_message) |message| self.allocator.free(message);
        switch (kind) {
            .remove_rule => {
                const rule = self.pending_rule orelse {
                    self.cancelSublayer();
                    return;
                };
                const result = policy.removeRuleWithMessage(
                    self.allocator,
                    backend,
                    self.sandbox_name,
                    rule,
                    origin,
                    &backend_message,
                );
                if (result) |_| {
                    self.clearPending();
                    self.layer = .root;
                    try self.safeRefresh(backend);
                    try self.setSuccess("\u{2713} Removed rule");
                } else |err| {
                    self.clearPending();
                    self.layer = .root;
                    try self.applyOperationError(err, backend_message);
                }
            },
            .conflict => {
                const decision = self.pending_decision;
                const host = self.pending_host orelse {
                    self.cancelSublayer();
                    return;
                };
                const host_copy = self.allocator.dupe(u8, host) catch return error.OutOfMemory;
                defer self.allocator.free(host_copy);
                const result = if (self.pending_fallback_resource)
                    policy.resolveConflictByResourceAndRetryNoRefreshWithMessage(
                        self.allocator,
                        backend,
                        self.sandbox_name,
                        host_copy,
                        decision,
                        origin,
                        &backend_message,
                    )
                else
                    policy.resolveConflictAndRetryNoRefreshWithMessage(
                        self.allocator,
                        backend,
                        self.sandbox_name,
                        host_copy,
                        decision,
                        self.pending_opposite.items,
                        origin,
                        &backend_message,
                    );
                if (result) |_| {
                    self.clearPending();
                    self.layer = .root;
                    _ = self.removeCheckedHost(host_copy);
                    try self.safeRefresh(backend);
                    try self.setDecisionSuccess(decision, host_copy);
                } else |err| {
                    self.clearPending();
                    self.layer = .root;
                    try self.applyOperationError(err, backend_message);
                }
            },
        }
    }

    fn requestDecision(
        self: *NetworkDialog,
        backend: sandbox.backend.SbxBackend,
        host_in: []const u8,
        decision: sandbox.backend.Decision,
        origin: security.authz.Origin,
    ) Error!RequestOutcome {
        self.clearFeedback();
        const host = self.allocator.dupe(u8, host_in) catch return error.OutOfMemory;
        defer self.allocator.free(host);
        security.input.validateHostname(host) catch |err| {
            try self.setError(validationMessage(err));
            return .failed;
        };

        const opposite = policy.findOppositeSandboxRules(
            self.allocator,
            self.rules,
            self.sandbox_name,
            host,
            decision,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.BackendFailed,
        };
        defer self.allocator.free(opposite);
        if (opposite.len > 0) {
            try self.openConflictConfirm(host, decision, opposite, false, null);
            return .prompted;
        }

        var backend_message: ?[]u8 = null;
        defer if (backend_message) |message| self.allocator.free(message);
        const result = if (decision == .allow)
            policy.allowHostWithMessage(self.allocator, backend, self.sandbox_name, host, origin, &backend_message)
        else
            policy.denyHostWithMessage(self.allocator, backend, self.sandbox_name, host, origin, &backend_message);
        if (result) |_| {
            try self.safeRefresh(backend);
            return .completed;
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.ExplicitHostUserActionRequired => return err,
            error.Conflict => {
                // E2: sbx reported a conflict for an opposite rule not in the last snapshot.
                // Refresh `sbx policy ls` and resolve matching rules by --id; only fall
                // back to --resource <host> when no matching rule ID exists.
                var refreshed_any = false;
                switch (backend.listPolicies(self.allocator, self.sandbox_name)) {
                    .ok => |items| {
                        self.freeRules();
                        self.rules = items;
                        self.clampRules();
                        refreshed_any = true;
                    },
                    .err => |be_val| {
                        var be = be_val;
                        defer be.deinit(self.allocator);
                        try self.setBackendError("policy ls failed", &be);
                    },
                }
                if (refreshed_any) {
                    const fresh_opposite = policy.findOppositeSandboxRules(
                        self.allocator,
                        self.rules,
                        self.sandbox_name,
                        host,
                        decision,
                    ) catch |find_err| switch (find_err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => return error.BackendFailed,
                    };
                    defer self.allocator.free(fresh_opposite);
                    if (fresh_opposite.len > 0) {
                        try self.openConflictConfirm(host, decision, fresh_opposite, false, backend_message);
                    } else {
                        try self.openConflictConfirm(host, decision, &.{}, true, backend_message);
                    }
                } else {
                    try self.openConflictConfirm(host, decision, &.{}, true, backend_message);
                }
                return .prompted;
            },
            else => {
                try self.applyOperationError(err, backend_message);
                return .failed;
            },
        }
    }

    fn batchDecision(
        self: *NetworkDialog,
        backend: sandbox.backend.SbxBackend,
        decision: sandbox.backend.Decision,
        origin: security.authz.Origin,
    ) Error!void {
        self.clearFeedback();
        self.pruneCheckedHosts();
        if (self.checked_hosts.items.len == 0) return;
        var targets = try self.collectVisibleCheckedTargets();
        defer self.freeTargetHosts(&targets);
        if (targets.items.len == 0) return;

        var succeeded: usize = 0;
        var failed: usize = 0;
        var first_detail: ?[]u8 = null;
        defer if (first_detail) |detail| self.allocator.free(detail);
        var conflict_prompted = false;

        for (targets.items) |host| {
            security.input.validateHostname(host) catch |err| {
                failed += 1;
                if (first_detail == null) first_detail = self.allocator.dupe(u8, validationMessage(err)) catch null;
                continue;
            };
            const opposite = policy.findOppositeSandboxRules(
                self.allocator,
                self.rules,
                self.sandbox_name,
                host,
                decision,
            ) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.BackendFailed,
            };
            defer self.allocator.free(opposite);
            if (opposite.len > 0) {
                if (succeeded > 0) {
                    // Host 1 already mutated sandbox policy; refresh rules/logs
                    // before prompting so a cancelled conflict never leaves stale views
                    // and so pending_opposite points into the refreshed `self.rules`.
                    try self.safeRefresh(backend);
                    const fresh_opposite = policy.findOppositeSandboxRules(
                        self.allocator,
                        self.rules,
                        self.sandbox_name,
                        host,
                        decision,
                    ) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => return error.BackendFailed,
                    };
                    defer self.allocator.free(fresh_opposite);
                    if (fresh_opposite.len > 0) {
                        try self.openConflictConfirm(host, decision, fresh_opposite, false, null);
                        conflict_prompted = true;
                        break;
                    }
                    // Refreshed snapshot no longer lists an opposite rule; try host now.
                } else {
                    try self.openConflictConfirm(host, decision, opposite, false, null);
                    conflict_prompted = true;
                    break;
                }
            }

            var backend_message: ?[]u8 = null;
            defer if (backend_message) |message| self.allocator.free(message);
            const result = if (decision == .allow)
                policy.allowHostWithMessage(self.allocator, backend, self.sandbox_name, host, origin, &backend_message)
            else
                policy.denyHostWithMessage(self.allocator, backend, self.sandbox_name, host, origin, &backend_message);
            if (result) |_| {
                _ = self.removeCheckedHost(host);
                succeeded += 1;
            } else |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.ExplicitHostUserActionRequired => return error.ExplicitHostUserActionRequired,
                error.Conflict => {
                    if (succeeded > 0) try self.safeRefresh(backend);
                    var refreshed_any = false;
                    switch (backend.listPolicies(self.allocator, self.sandbox_name)) {
                        .ok => |items| {
                            self.freeRules();
                            self.rules = items;
                            self.clampRules();
                            refreshed_any = true;
                        },
                        .err => |be_val| {
                            var be = be_val;
                            defer be.deinit(self.allocator);
                            try self.setBackendError("policy ls failed", &be);
                        },
                    }
                    if (refreshed_any) {
                        const fresh_opposite = policy.findOppositeSandboxRules(
                            self.allocator,
                            self.rules,
                            self.sandbox_name,
                            host,
                            decision,
                        ) catch |find_err| switch (find_err) {
                            error.OutOfMemory => return error.OutOfMemory,
                            else => return error.BackendFailed,
                        };
                        defer self.allocator.free(fresh_opposite);
                        if (fresh_opposite.len > 0) {
                            try self.openConflictConfirm(host, decision, fresh_opposite, false, backend_message);
                        } else {
                            try self.openConflictConfirm(host, decision, &.{}, true, backend_message);
                        }
                    } else {
                        try self.openConflictConfirm(host, decision, &.{}, true, backend_message);
                    }
                    conflict_prompted = true;
                    break;
                },
                else => {
                    failed += 1;
                    if (first_detail == null) {
                        first_detail = if (backend_message) |message|
                            std.fmt.allocPrint(self.allocator, "backend operation failed: {s}", .{message}) catch null
                        else
                            self.allocator.dupe(u8, validationMessage(err)) catch null;
                    }
                },
            }
        }

        if (conflict_prompted) return;
        if (succeeded > 0) try self.safeRefresh(backend);

        const action_word: []const u8 = if (decision == .allow) "Allowed" else "Denied";
        const summary = std.fmt.allocPrint(
            self.allocator,
            "{s} {d}/{d}",
            .{ action_word, succeeded, targets.items.len },
        ) catch return error.OutOfMemory;
        defer self.allocator.free(summary);
        var success_buf: [160]u8 = undefined;
        const success_raw: ?[]const u8 = if (succeeded > 0)
            std.fmt.bufPrint(&success_buf, "\u{2713} {s}", .{summary}) catch null
        else
            null;
        if (failed == 0) {
            if (success_raw) |text| try self.setSuccess(text);
            return;
        }
        var error_raw: ?[]u8 = null;
        defer if (error_raw) |text| self.allocator.free(text);
        const detail = first_detail orelse "failed";
        error_raw = std.fmt.allocPrint(
            self.allocator,
            "{s} ({d} failed): {s}",
            .{ summary, failed, detail },
        ) catch return error.OutOfMemory;
        try self.setBatchFeedback(success_raw, error_raw, null);
    }

    fn openConflictConfirm(
        self: *NetworkDialog,
        host: []const u8,
        decision: sandbox.backend.Decision,
        opposite: []const *const sandbox.backend.PolicyRule,
        fallback_resource: bool,
        conflict_message: ?[]const u8,
    ) Error!void {
        self.clearPending();
        self.pending_host = self.allocator.dupe(u8, host) catch return error.OutOfMemory;
        errdefer self.clearPending();
        self.pending_kind = .conflict;
        self.pending_decision = decision;
        self.pending_fallback_resource = fallback_resource;
        if (conflict_message) |message| {
            const clean = security.display.sanitizeUiText(self.allocator, message) catch return error.OutOfMemory;
            self.pending_conflict_message = clean;
        }
        if (!fallback_resource) {
            self.pending_opposite.ensureTotalCapacity(self.allocator, opposite.len) catch return error.OutOfMemory;
            for (opposite) |rule_ptr| self.pending_opposite.appendAssumeCapacity(rule_ptr);
        }
        self.layer = .confirm;
    }

    fn promptRemoveSelectedRule(self: *NetworkDialog) Error!void {
        const rule = self.selectedRule() orelse return;
        const scope = policy.classifyScope(rule);
        if (scope != .sandbox) {
            try self.setErrorFmt("refused: {s} rules are not removable", .{scopeWord(scope)});
            return;
        }
        if (!std.mem.eql(u8, rule.resource_type, "network")) {
            try self.setError("refused: non-network rules are not removable");
            return;
        }
        if (!rule.editable) {
            try self.setError("refused: non-editable rules are not removable");
            return;
        }
        if (!policy.isRemovableSandboxNetworkRule(rule, self.sandbox_name)) {
            try self.setError("refused: rule does not belong to the active sandbox");
            return;
        }
        self.clearPending();
        self.pending_kind = .remove_rule;
        self.pending_rule = rule;
        self.layer = .confirm;
    }

    /// Cancel any nested sub-form or confirmation, returning to the root dialog.
    pub fn cancelSublayer(self: *NetworkDialog) void {
        self.clearPending();
        self.manual_len = 0;
        @memset(&self.manual_buf, 0);
        self.clearFeedback();
        self.layer = .root;
    }
};

/// `vaxis` modal renderer for `NetworkDialog` using frame arena sanitized
/// grapheme slices and display widths computed via `vaxis.gwidth`.
/// @implements(NET-POL-001.I4#a3e5e0fb)
pub const NetworkDialogRenderer = struct {
    arena: std.heap.ArenaAllocator,

    /// Create a renderer backed by `allocator`.
    pub fn init(allocator: std.mem.Allocator) NetworkDialogRenderer {
        return .{ .arena = std.heap.ArenaAllocator.init(allocator) };
    }

    /// Release the frame arena.
    pub fn deinit(self: *NetworkDialogRenderer) void {
        self.arena.deinit();
        self.* = undefined;
    }

    fn cleanField(arena: std.mem.Allocator, text: []const u8) Error![]const u8 {
        return security.display.sanitizeUiText(arena, text) catch return error.OutOfMemory;
    }

    fn resourceSummary(arena: std.mem.Allocator, resources: []const []const u8) Error![]const u8 {
        if (resources.len == 0) return "-";
        const first = try cleanField(arena, resources[0]);
        if (resources.len == 1) return first;
        return std.fmt.allocPrint(arena, "{s} (+{d} more)", .{ first, resources.len - 1 }) catch return error.OutOfMemory;
    }

    fn drawCleanText(
        win: vaxis.Window,
        col: u16,
        row: u16,
        text: []const u8,
        max_cols: u16,
        fg: tui.tokens.Rgb,
        bg: tui.tokens.Rgb,
        bold: bool,
    ) usize {
        if (max_cols == 0 or row >= win.height or col >= win.width) return 0;
        const limit: usize = @min(@as(usize, max_cols), @as(usize, win.width - col));
        if (limit == 0) return 0;
        const start: usize = col;
        var x: usize = col;
        const style = vaxis.Cell.Style{ .fg = fg.toVaxis(), .bg = bg.toVaxis(), .bold = bold };
        var iterator = vaxis.unicode.graphemeIterator(text);
        while (iterator.next()) |grapheme| {
            const bytes = text[grapheme.start .. grapheme.start + grapheme.len];
            const width = vaxis.gwidth.gwidth(bytes, .unicode);
            if (width == 0 or width > 2) continue;
            if (x + width > start + limit) break;
            win.writeCell(@intCast(x), row, .{
                .char = .{ .grapheme = bytes, .width = @intCast(width) },
                .style = style,
            });
            if (width == 2 and x + 1 < win.width) {
                win.writeCell(@intCast(x + 1), row, .{
                    .char = .{ .grapheme = " ", .width = 1 },
                    .style = style,
                });
            }
            x += width;
        }
        return x - start;
    }

    fn drawBorder(win: vaxis.Window, boundary: tui.tokens.Rgb, bg: tui.tokens.Rgb) void {
        const border_style = vaxis.Cell.Style{ .fg = boundary.toVaxis(), .bg = bg.toVaxis(), .bold = true };
        if (win.width == 0 or win.height == 0) return;
        var col: u16 = 0;
        while (col < win.width) : (col += 1) {
            if (win.height == 1) {
                const glyph: []const u8 = if (win.width == 1) "\u{2500}" else if (col == 0) "\u{256D}" else if (col == win.width - 1) "\u{256E}" else "\u{2500}";
                win.writeCell(col, 0, .{ .char = .{ .grapheme = glyph, .width = 1 }, .style = border_style });
                continue;
            }
            const top_glyph: []const u8 = if (win.width == 1) "\u{2500}" else if (col == 0) "\u{256D}" else if (col == win.width - 1) "\u{256E}" else "\u{2500}";
            const bottom_glyph: []const u8 = if (win.width == 1) "\u{2500}" else if (col == 0) "\u{2570}" else if (col == win.width - 1) "\u{256F}" else "\u{2500}";
            win.writeCell(col, 0, .{ .char = .{ .grapheme = top_glyph, .width = 1 }, .style = border_style });
            win.writeCell(col, win.height - 1, .{ .char = .{ .grapheme = bottom_glyph, .width = 1 }, .style = border_style });
        }
        if (win.height > 2) {
            var row: u16 = 1;
            while (row + 1 < win.height) : (row += 1) {
                win.writeCell(0, row, .{ .char = .{ .grapheme = "\u{2502}", .width = 1 }, .style = border_style });
                if (win.width > 1) {
                    win.writeCell(win.width - 1, row, .{ .char = .{ .grapheme = "\u{2502}", .width = 1 }, .style = border_style });
                }
            }
        }
    }

    fn textWidth(text: []const u8) u16 {
        var total: usize = 0;
        var it = vaxis.unicode.graphemeIterator(text);
        while (it.next()) |g| {
            total += vaxis.gwidth.gwidth(text[g.start .. g.start + g.len], .unicode);
        }
        return @intCast(@min(total, std.math.maxInt(u16)));
    }

    const BadgeMatch = struct { is_allow: bool, id: ?[]const u8 };

    fn looksLikeUuid(id: []const u8) bool {
        if (id.len != 36) return false;
        return id[8] == '-' and id[13] == '-' and id[18] == '-' and id[23] == '-';
    }

    fn policyBadgeForHost(dialog: *const NetworkDialog, host: []const u8) ?BadgeMatch {
        var allow = false;
        var allow_id: ?[]const u8 = null;
        var deny = false;
        var deny_id: ?[]const u8 = null;
        for (dialog.rules) |*rule| {
            if (!std.mem.eql(u8, rule.resource_type, "network")) continue;
            if (rule.status) |status| {
                if (!std.ascii.eqlIgnoreCase(status, "active")) continue;
            }
            if (policy.isImplicitFallbackDeny(rule)) continue;
            if (policy.classifyScope(rule) == .sandbox and !policy.ruleBelongsToSandbox(rule, dialog.sandbox_name)) continue;
            if (!policy.ruleMatchesHost(rule, host)) continue;
            if (std.ascii.eqlIgnoreCase(rule.decision, "deny")) {
                deny = true;
                if (deny_id == null) deny_id = rule.id;
            } else if (std.ascii.eqlIgnoreCase(rule.decision, "allow")) {
                allow = true;
                if (allow_id == null) allow_id = rule.id;
            }
        }
        if (deny) return .{ .is_allow = false, .id = deny_id };
        if (allow) return .{ .is_allow = true, .id = allow_id };
        return null;
    }

    fn tabFooter(section: Section) []const u8 {
        return switch (section) {
            .connections => "Tab \u{00B7} f filter \u{00B7} j/k \u{00B7} Space check \u{00B7} Shift+A all \u{00B7} a allow \u{00B7} b deny \u{00B7} m \u{00B7} Esc close",
            .rules => "Tab tab \u{00B7} j/k move \u{00B7} m manual \u{00B7} r remove \u{00B7} Esc close",
            .approvals => "Tab \u{00B7} j/k \u{00B7} Space check \u{00B7} Shift+A all \u{00B7} \u{2190}/\u{2192} \u{00B7} y/Enter approve \u{00B7} x dismiss \u{00B7} Esc close",
        };
    }

    fn activeRows(dialog: *const NetworkDialog) struct { total: usize, selected: usize } {
        return switch (dialog.section) {
            .connections => .{ .total = dialog.connectionCount(), .selected = dialog.selected_connection },
            .rules => .{ .total = dialog.rules.len, .selected = dialog.selected_rule },
            .approvals => .{ .total = dialog.approvals.count(), .selected = dialog.approvals.selectedIndex() },
        };
    }

    /// Draw the Network dialog into `win` with zero column overflow.
    /// @implements(NET-POL-001.I4#a3e5e0fb)
    /// @implements(NET-POL-001.I8#e9c74b12)
    /// @implements(NET-POL-001.I9#24810f6b)
    /// @implements(TUI-NAV-001.I7#ac3ac8ac)
    pub fn drawIntoWindow(self: *NetworkDialogRenderer, win: vaxis.Window, dialog: *NetworkDialog) Error!void {
        if (win.width == 0 or win.height == 0) return;
        _ = self.arena.reset(.retain_capacity);
        const arena = self.arena.allocator();
        const theme = tui.tokens.activeTheme();
        const bg = theme.surface_panel;
        const fg = theme.text_primary;

        win.fill(.{
            .char = .{ .grapheme = " ", .width = 1 },
            .style = .{ .fg = fg.toVaxis(), .bg = bg.toVaxis() },
        });
        const boundary = if (dialog.layer == .confirm) theme.border_danger else theme.border_dialog;
        drawBorder(win, boundary, bg);
        if (win.width < 6 or win.height < 4) return;

        const inner_x: u16 = 2;
        const inner_w: u16 = win.width - 4;
        if (inner_w == 0) return;
        if (dialog.layer == .confirm) {
            try self.drawConfirm(win, arena, dialog, inner_x, inner_w, bg);
            return;
        }
        if (dialog.layer == .sub_form) {
            try self.drawManualForm(win, arena, dialog, inner_x, inner_w, bg);
            return;
        }

        _ = drawCleanText(win, inner_x, 1, "Network Policy", inner_w, fg, bg, true);
        const has_footer = win.height >= 6;
        const has_status = win.height >= 7;
        const content_top: u16 = 3;
        const content_bottom: u16 = if (has_status) win.height - 3 else if (has_footer) win.height - 2 else win.height - 1;
        const content_rows: usize = if (content_bottom > content_top) content_bottom - content_top else 0;
        dialog.visible_rows = if (content_rows > 0) content_rows else 1;

        // Scroll indicator (and connection filter) right-aligned on header row.
        const active = activeRows(dialog);
        if (active.total > content_rows and content_rows > 0) {
            const start = scrollStart(active.selected, active.total, content_rows);
            const end = @min(start + content_rows, active.total);
            const scroll_text = if (dialog.section == .connections)
                std.fmt.allocPrint(arena, "{s} \u{00B7} {d}-{d} / {d}", .{ filterWord(dialog.filter), start + 1, end, active.total }) catch return error.OutOfMemory
            else
                std.fmt.allocPrint(arena, "{d}-{d} / {d}", .{ start + 1, end, active.total }) catch return error.OutOfMemory;
            const rw = textWidth(scroll_text);
            if (rw + 2 < inner_w) {
                _ = drawCleanText(win, inner_x + inner_w - rw, 1, scroll_text, rw, theme.text_secondary, bg, false);
            }
        }

        // Tabs row: `[ Connections (N) ]  Active Rules (N)  Approvals (N)`.
        var tab_col: u16 = inner_x;
        const conn_txt = if (dialog.section == .connections)
            std.fmt.allocPrint(arena, "[ Connections ({d}) ]", .{dialog.connectionCount()}) catch return error.OutOfMemory
        else
            std.fmt.allocPrint(arena, "Connections ({d})", .{dialog.connectionCount()}) catch return error.OutOfMemory;
        const rules_txt = if (dialog.section == .rules)
            std.fmt.allocPrint(arena, "[ Active Rules ({d}) ]", .{dialog.rules.len}) catch return error.OutOfMemory
        else
            std.fmt.allocPrint(arena, "Active Rules ({d})", .{dialog.rules.len}) catch return error.OutOfMemory;
        const apr_txt = if (dialog.section == .approvals)
            std.fmt.allocPrint(arena, "[ Approvals ({d}) ]", .{dialog.approvals.count()}) catch return error.OutOfMemory
        else
            std.fmt.allocPrint(arena, "Approvals ({d})", .{dialog.approvals.count()}) catch return error.OutOfMemory;
        const tabs = [_]struct { text: []const u8, active: bool }{
            .{ .text = conn_txt, .active = dialog.section == .connections },
            .{ .text = rules_txt, .active = dialog.section == .rules },
            .{ .text = apr_txt, .active = dialog.section == .approvals },
        };
        for (tabs, 0..) |tab, idx| {
            if (idx > 0) {
                if (tab_col < win.width) {
                    const written_gap = drawCleanText(win, tab_col, 2, "  ", inner_x + inner_w -| tab_col, theme.text_secondary, bg, false);
                    tab_col += @intCast(written_gap);
                }
            }
            if (tab_col >= win.width) break;
            const written_tab = drawCleanText(
                win,
                tab_col,
                2,
                tab.text,
                inner_x + inner_w -| tab_col,
                if (tab.active) theme.border_dialog else theme.text_secondary,
                bg,
                tab.active,
            );
            tab_col += @intCast(written_tab);
        }

        if (content_rows > 0 and content_top < content_bottom) {
            switch (dialog.section) {
                .connections => {
                    const total = dialog.connectionCount();
                    if (total == 0) {
                        if (dialog.loading.message()) |msg| {
                            const line = std.fmt.allocPrint(arena, "{s} {s}", .{ dialog.loading.glyph(), msg }) catch return error.OutOfMemory;
                            _ = drawCleanText(win, inner_x, content_top, line, inner_w, theme.border_dialog, bg, true);
                        } else {
                            _ = drawCleanText(win, inner_x, content_top, "(no connections)", inner_w, theme.text_secondary, bg, false);
                        }
                    } else {
                        const start = scrollStart(dialog.selected_connection, total, content_rows);
                        const visible = @min(content_rows, total - start);
                        for (0..visible) |offset| {
                            const index = start + offset;
                            const entry = dialog.connectionAt(index).?;
                            const row: u16 = content_top + @as(u16, @intCast(offset));
                            const selected = index == dialog.selected_connection;
                            const checked = dialog.isHostChecked(entry.host);
                            // I9: resolve the active policy badge before choosing row colors.
                            const badge_match = policyBadgeForHost(dialog, entry.host);
                            const allowed = if (badge_match) |match| match.is_allow else entry.decision == .allow;
                            const row_fg = if (allowed) theme.success else theme.danger;
                            const row_bg = if (selected) theme.surface_selection else bg;
                            if (selected) {
                                var paint_x: u16 = 1;
                                while (paint_x + 1 < win.width) : (paint_x += 1) {
                                    win.writeCell(paint_x, row, .{
                                        .char = .{ .grapheme = " ", .width = 1 },
                                        .style = .{ .bg = row_bg.toVaxis() },
                                    });
                                }
                            }
                            var used: usize = drawCleanText(
                                win,
                                inner_x,
                                row,
                                if (selected) "> " else "  ",
                                inner_w,
                                row_fg,
                                row_bg,
                                selected,
                            );
                            if (used < inner_w) {
                                used += drawCleanText(
                                    win,
                                    inner_x + @as(u16, @intCast(used)),
                                    row,
                                    if (checked) "[x] " else "[ ] ",
                                    inner_w - @as(u16, @intCast(used)),
                                    if (checked) theme.success else theme.text_secondary,
                                    row_bg,
                                    checked,
                                );
                            }
                            if (used < inner_w) {
                                const clean_host = try cleanField(arena, entry.host);
                                used += drawCleanText(
                                    win,
                                    inner_x + @as(u16, @intCast(used)),
                                    row,
                                    clean_host,
                                    inner_w - @as(u16, @intCast(used)),
                                    row_fg,
                                    row_bg,
                                    selected,
                                );
                            }
                            if (used < inner_w) {
                                const historical_blocked = entry.decision == .deny;
                                const count_fg = if (allowed and !historical_blocked) theme.success else theme.danger;
                                const count_text = if (historical_blocked)
                                    std.fmt.allocPrint(arena, " (blocked x{d})", .{entry.count}) catch return error.OutOfMemory
                                else
                                    std.fmt.allocPrint(arena, " allowed x{d}", .{entry.count}) catch return error.OutOfMemory;
                                used += drawCleanText(
                                    win,
                                    inner_x + @as(u16, @intCast(used)),
                                    row,
                                    count_text,
                                    inner_w - @as(u16, @intCast(used)),
                                    count_fg,
                                    row_bg,
                                    selected,
                                );
                            }
                            if (badge_match) |match| {
                                const badge = if (match.is_allow) "[ALLOWED]" else "[DENIED]";
                                const badge_fg = if (match.is_allow) theme.success else theme.danger;
                                if (used < inner_w) {
                                    used += drawCleanText(
                                        win,
                                        inner_x + @as(u16, @intCast(used)),
                                        row,
                                        " ",
                                        inner_w - @as(u16, @intCast(used)),
                                        row_fg,
                                        row_bg,
                                        false,
                                    );
                                }
                                if (used < inner_w) {
                                    const badge_used = drawCleanText(win, inner_x + @as(u16, @intCast(used)), row, badge, inner_w - @as(u16, @intCast(used)), badge_fg, row_bg, selected);
                                    if (match.id) |rule_id| {
                                        if (rule_id.len > 0 and !looksLikeUuid(rule_id)) {
                                            const clean_rule_id = try cleanField(arena, rule_id);
                                            const id_suffix = std.fmt.allocPrint(arena, " ({s})", .{clean_rule_id}) catch return error.OutOfMemory;
                                            const suffix_col = inner_x + @as(u16, @intCast(used + badge_used));
                                            if (suffix_col < win.width) {
                                                _ = drawCleanText(win, suffix_col, row, id_suffix, inner_x + inner_w -| suffix_col, theme.text_secondary, row_bg, false);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
                .rules => {
                    if (dialog.rules.len == 0) {
                        if (dialog.loading.message()) |msg| {
                            const line = std.fmt.allocPrint(arena, "{s} {s}", .{ dialog.loading.glyph(), msg }) catch return error.OutOfMemory;
                            _ = drawCleanText(win, inner_x, content_top, line, inner_w, theme.border_dialog, bg, true);
                        } else {
                            _ = drawCleanText(win, inner_x, content_top, "(no rules)", inner_w, theme.text_secondary, bg, false);
                        }
                    } else {
                        const start = scrollStart(dialog.selected_rule, dialog.rules.len, content_rows);
                        const visible = @min(content_rows, dialog.rules.len - start);
                        for (0..visible) |offset| {
                            const index = start + offset;
                            const rule = &dialog.rules[index];
                            const row: u16 = content_top + @as(u16, @intCast(offset));
                            const selected = index == dialog.selected_rule;
                            const scope = policy.classifyScope(rule);
                            const clean_type = try cleanField(arena, rule.resource_type);
                            const clean_resource = try resourceSummary(arena, rule.resources);
                            var shadowed = false;
                            if (scope == .sandbox and
                                std.ascii.eqlIgnoreCase(rule.decision, "allow") and
                                std.mem.eql(u8, rule.resource_type, "network"))
                            {
                                for (rule.resources) |resource| {
                                    if (policy.isShadowedByOuterDeny(dialog.rules, resource)) {
                                        shadowed = true;
                                        break;
                                    }
                                }
                            }
                            const decision_txt = if (std.ascii.eqlIgnoreCase(rule.decision, "deny")) "DENY" else "ALLOW";
                            const line = std.fmt.allocPrint(
                                arena,
                                "{s}[{s}] {s}  {s}  {s}{s}",
                                .{
                                    if (selected) "> " else "  ",
                                    scopeWord(scope),
                                    decision_txt,
                                    clean_type,
                                    clean_resource,
                                    if (shadowed) " [!] shadowed" else "",
                                },
                            ) catch return error.OutOfMemory;
                            const row_fg = if (shadowed)
                                theme.warning
                            else if (scope == .sandbox)
                                fg
                            else
                                theme.text_secondary;
                            const row_bg = if (selected) theme.surface_selection else bg;
                            if (selected) {
                                var paint_x: u16 = 1;
                                while (paint_x + 1 < win.width) : (paint_x += 1) {
                                    win.writeCell(paint_x, row, .{
                                        .char = .{ .grapheme = " ", .width = 1 },
                                        .style = .{ .bg = row_bg.toVaxis() },
                                    });
                                }
                            }
                            _ = drawCleanText(win, inner_x, row, line, inner_w, row_fg, row_bg, selected);
                        }
                    }
                },
                .approvals => {
                    if (dialog.approvals.count() == 0) {
                        if (dialog.loading.message()) |msg| {
                            const line = std.fmt.allocPrint(arena, "{s} {s}", .{ dialog.loading.glyph(), msg }) catch return error.OutOfMemory;
                            _ = drawCleanText(win, inner_x, content_top, line, inner_w, theme.border_dialog, bg, true);
                        } else {
                            _ = drawCleanText(win, inner_x, content_top, "(no open approvals)", inner_w, theme.text_secondary, bg, false);
                        }
                    } else {
                        const total = dialog.approvals.count();
                        const start = scrollStart(dialog.approvals.selectedIndex(), total, content_rows);
                        const visible = @min(content_rows, total - start);
                        for (0..visible) |offset| {
                            const index = start + offset;
                            const item = dialog.approvals.itemAt(index).?;
                            const row: u16 = content_top + @as(u16, @intCast(offset));
                            const selected = index == dialog.approvals.selectedIndex();
                            const checked = dialog.approvals.isChecked(item.id());
                            const row_bg = if (selected) theme.surface_selection else bg;
                            if (selected) {
                                var paint_x: u16 = 1;
                                while (paint_x + 1 < win.width) : (paint_x += 1) {
                                    win.writeCell(paint_x, row, .{
                                        .char = .{ .grapheme = " ", .width = 1 },
                                        .style = .{ .bg = row_bg.toVaxis() },
                                    });
                                }
                            }
                            var used: usize = drawCleanText(
                                win,
                                inner_x,
                                row,
                                if (selected) "> " else "  ",
                                inner_w,
                                if (selected) fg else theme.warning,
                                row_bg,
                                selected,
                            );
                            if (used < inner_w) {
                                used += drawCleanText(
                                    win,
                                    inner_x + @as(u16, @intCast(used)),
                                    row,
                                    if (checked) "[x] " else "[ ] ",
                                    inner_w - @as(u16, @intCast(used)),
                                    if (checked) theme.success else theme.text_secondary,
                                    row_bg,
                                    checked,
                                );
                            }
                            if (used < inner_w) {
                                const clean_title = try cleanField(arena, item.title());
                                const grant_count = approvals.grantOptionCount(&item.request);
                                const suffix = if (grant_count > 0) blk: {
                                    const option = approvals.nthGrantOption(&item.request, item.selected_grant % grant_count).?;
                                    const clean_label = try cleanField(arena, option.label);
                                    break :blk std.fmt.allocPrint(arena, " [{s}]{s}", .{
                                        clean_label,
                                        if (grant_count > 1) blk2: {
                                            break :blk2 std.fmt.allocPrint(arena, " ({d}/{d})", .{ (item.selected_grant % grant_count) + 1, grant_count }) catch return error.OutOfMemory;
                                        } else "",
                                    }) catch return error.OutOfMemory;
                                } else " [no grant option]";
                                const line = std.fmt.allocPrint(arena, "{s}{s}", .{ clean_title, suffix }) catch return error.OutOfMemory;
                                _ = drawCleanText(
                                    win,
                                    inner_x + @as(u16, @intCast(used)),
                                    row,
                                    line,
                                    inner_w - @as(u16, @intCast(used)),
                                    if (selected) fg else theme.warning,
                                    row_bg,
                                    selected,
                                );
                            }
                        }
                    }
                },
            }
        }

        if (has_status) {
            const status_row: u16 = win.height - 3;
            if (dialog.loading.message()) |text| {
                const line = std.fmt.allocPrint(arena, "{s} {s}", .{ dialog.loading.glyph(), text }) catch return error.OutOfMemory;
                _ = drawCleanText(win, inner_x, status_row, line, inner_w, theme.border_dialog, bg, true);
            } else if (dialog.inlineError()) |text| {
                const clean = try cleanField(arena, text);
                _ = drawCleanText(win, inner_x, status_row, clean, inner_w, theme.danger, bg, true);
            } else if (dialog.notice()) |text| {
                const clean = try cleanField(arena, text);
                _ = drawCleanText(win, inner_x, status_row, clean, inner_w, theme.warning, bg, false);
            } else if (dialog.success()) |text| {
                const clean = try cleanField(arena, text);
                _ = drawCleanText(win, inner_x, status_row, clean, inner_w, theme.success, bg, true);
            }
        }
        if (has_footer) {
            const footer_row: u16 = win.height - 2;
            if (!has_status and dialog.loading.message() != null) {
                const line = std.fmt.allocPrint(arena, "{s} {s}", .{ dialog.loading.glyph(), dialog.loading.message().? }) catch return error.OutOfMemory;
                _ = drawCleanText(win, inner_x, footer_row, line, inner_w, theme.border_dialog, bg, true);
            } else {
                const footer_text = if (dialog.loading.isActive()) "Processing... \u{00B7} Esc close" else tabFooter(dialog.section);
                _ = drawCleanText(win, inner_x, footer_row, footer_text, inner_w, theme.text_secondary, bg, false);
            }
        }
    }

    fn drawManualForm(
        self: *NetworkDialogRenderer,
        win: vaxis.Window,
        arena: std.mem.Allocator,
        dialog: *const NetworkDialog,
        inner_x: u16,
        inner_w: u16,
        bg: tui.tokens.Rgb,
    ) Error!void {
        _ = self;
        const theme = tui.tokens.activeTheme();
        const fg = theme.text_primary;
        _ = drawCleanText(win, inner_x, 1, "Manual Host Policy", inner_w, fg, bg, true);
        if (win.height <= 4) return;
        const allow_box = if (dialog.manual_mode == .allow) "[x]" else "[ ]";
        const deny_box = if (dialog.manual_mode == .deny) "[x]" else "[ ]";
        const mode_line = std.fmt.allocPrint(arena, "{s} Allow   {s} Deny", .{ allow_box, deny_box }) catch return error.OutOfMemory;
        _ = drawCleanText(win, inner_x, 2, mode_line, inner_w, theme.border_dialog, bg, true);
        const clean_input = try cleanField(arena, dialog.manual_buf[0..dialog.manual_len]);
        const host_line = std.fmt.allocPrint(arena, "Host: {s}", .{clean_input}) catch return error.OutOfMemory;
        _ = drawCleanText(win, inner_x, 3, host_line, inner_w, fg, bg, false);
        if (win.height >= 7) {
            if (dialog.loading.message()) |text| {
                const line = std.fmt.allocPrint(arena, "{s} {s}", .{ dialog.loading.glyph(), text }) catch return error.OutOfMemory;
                _ = drawCleanText(win, inner_x, win.height - 3, line, inner_w, theme.border_dialog, bg, true);
            } else if (dialog.inlineError()) |text| {
                const clean = try cleanField(arena, text);
                _ = drawCleanText(win, inner_x, 4, clean, inner_w, theme.danger, bg, true);
            }
            const footer_text = if (dialog.loading.isActive()) "Processing...  Esc cancel" else "Tab allow/deny  Enter submit  Esc cancel";
            _ = drawCleanText(win, inner_x, win.height - 2, footer_text, inner_w, theme.text_secondary, bg, false);
        } else if (win.height >= 6 and dialog.loading.message() != null) {
            const line = std.fmt.allocPrint(arena, "{s} {s}", .{ dialog.loading.glyph(), dialog.loading.message().? }) catch return error.OutOfMemory;
            _ = drawCleanText(win, inner_x, win.height - 2, line, inner_w, theme.border_dialog, bg, true);
        }
    }

    fn drawConfirm(
        self: *NetworkDialogRenderer,
        win: vaxis.Window,
        arena: std.mem.Allocator,
        dialog: *const NetworkDialog,
        inner_x: u16,
        inner_w: u16,
        bg: tui.tokens.Rgb,
    ) Error!void {
        _ = self;
        const theme = tui.tokens.activeTheme();
        _ = drawCleanText(win, inner_x, 1, "Confirm Network Policy Change", inner_w, theme.danger, bg, true);
        if (win.height <= 4) return;
        var row: u16 = 2;
        const kind = dialog.pending_kind orelse .conflict;
        if (kind == .remove_rule) {
            const rule = dialog.pending_rule;
            const clean_id = if (rule) |r| try cleanField(arena, r.id orelse "-") else "-";
            const clean_resource = if (rule) |r| try resourceSummary(arena, r.resources) else "-";
            const line = std.fmt.allocPrint(arena, "Remove sandbox network rule {s} ({s})?", .{ clean_id, clean_resource }) catch return error.OutOfMemory;
            _ = drawCleanText(win, inner_x, row, line, inner_w, theme.text_primary, bg, false);
            row += 1;
        } else {
            const clean_host = try cleanField(arena, dialog.pending_host orelse "");
            const verb = if (dialog.pending_decision == .allow) "allow" else "deny";
            if (dialog.pending_conflict_message) |message| {
                const clean_message = try cleanField(arena, message);
                const prefix = std.fmt.allocPrint(arena, "Conflict: {s}", .{clean_message}) catch return error.OutOfMemory;
                _ = drawCleanText(win, inner_x, row, prefix, inner_w, theme.danger, bg, true);
                row += 1;
            }
            if (dialog.pending_fallback_resource) {
                const line = std.fmt.allocPrint(arena, "Remove opposite sandbox rule by resource {s} and {s} it?", .{ clean_host, verb }) catch return error.OutOfMemory;
                _ = drawCleanText(win, inner_x, row, line, inner_w, theme.text_primary, bg, false);
                row += 1;
            } else {
                const line = std.fmt.allocPrint(arena, "Remove {d} opposite sandbox rule(s) and {s} {s}?", .{ dialog.pending_opposite.items.len, verb, clean_host }) catch return error.OutOfMemory;
                _ = drawCleanText(win, inner_x, row, line, inner_w, theme.text_primary, bg, false);
                row += 1;
                for (dialog.pending_opposite.items) |rule| {
                    if (row + 1 >= win.height - 1) break;
                    const clean_id = try cleanField(arena, rule.id orelse "-");
                    const clean_resource = try resourceSummary(arena, rule.resources);
                    const rline = std.fmt.allocPrint(arena, "  - {s} [{s}] {s}", .{
                        clean_id,
                        if (std.mem.eql(u8, rule.decision, "deny")) "deny" else "allow",
                        clean_resource,
                    }) catch return error.OutOfMemory;
                    _ = drawCleanText(win, inner_x, row, rline, inner_w, theme.danger, bg, false);
                    row += 1;
                }
            }
        }
        if (win.height >= 7) {
            if (dialog.loading.message()) |text| {
                const line = std.fmt.allocPrint(arena, "{s} {s}", .{ dialog.loading.glyph(), text }) catch return error.OutOfMemory;
                _ = drawCleanText(win, inner_x, win.height - 3, line, inner_w, theme.border_dialog, bg, true);
            }
            const footer_text = if (dialog.loading.isActive()) "Processing...  Esc cancel" else "Enter/y confirm   Esc/n cancel";
            const footer_fg = if (dialog.loading.isActive()) theme.text_secondary else theme.danger;
            _ = drawCleanText(win, inner_x, win.height - 2, footer_text, inner_w, footer_fg, bg, !dialog.loading.isActive());
        } else if (win.height >= 6) {
            if (dialog.loading.message()) |text| {
                const line = std.fmt.allocPrint(arena, "{s} {s}", .{ dialog.loading.glyph(), text }) catch return error.OutOfMemory;
                _ = drawCleanText(win, inner_x, win.height - 2, line, inner_w, theme.border_dialog, bg, true);
            } else {
                _ = drawCleanText(win, inner_x, win.height - 2, "Enter/y confirm   Esc/n cancel", inner_w, theme.danger, bg, true);
            }
        }
    }
};

// ---------------------------------------------------------------------------
// Live session DialogProvider wiring (NET-IN-001, NET-POL-001)
// ---------------------------------------------------------------------------

fn ensureNotEmpty(text: []const u8, fallback: []const u8) []const u8 {
    return if (text.len > 0) text else fallback;
}

const NetworkSnapshot = struct {
    connections: ?[]sandbox.backend.NetworkLogEntry = null,
    rules: ?[]sandbox.backend.PolicyRule = null,
    approvals: ?[]sandbox.backend.ApprovalRequest = null,
    first_error: ?[]u8 = null,

    fn deinit(self: *NetworkSnapshot, allocator: std.mem.Allocator) void {
        if (self.connections) |items| sandbox.backend.freeItems(sandbox.backend.NetworkLogEntry, allocator, items);
        if (self.rules) |items| sandbox.backend.freeItems(sandbox.backend.PolicyRule, allocator, items);
        if (self.approvals) |items| sandbox.backend.freeItems(sandbox.backend.ApprovalRequest, allocator, items);
        if (self.first_error) |msg| allocator.free(msg);
        self.* = .{};
    }

    fn recordBackendError(self: *NetworkSnapshot, allocator: std.mem.Allocator, prefix: []const u8, be: *const sandbox.backend.BackendError) void {
        if (self.first_error != null) return;
        const stderr = be.sanitizedStderr();
        self.first_error = if (stderr.len > 0)
            std.fmt.allocPrint(allocator, "{s}: {s}: {s}", .{ prefix, be.summary(), stderr }) catch null
        else
            std.fmt.allocPrint(allocator, "{s}: {s}", .{ prefix, be.summary() }) catch null;
    }
};

fn fetchNetworkSnapshot(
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

const NetworkJob = struct {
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

        fn deinit(self: *Task, allocator: std.mem.Allocator) void {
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

        fn deinit(self: *Result, allocator: std.mem.Allocator) void {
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

    fn deinit(self: *NetworkJob) void {
        if (self.thread) |thread| {
            thread.join();
            self.thread = null;
        }
        self.task.deinit(self.allocator);
        self.result.deinit(self.allocator);
        self.allocator.free(self.sandbox_name);
        self.allocator.destroy(self);
    }

    fn start(self: *NetworkJob) void {
        self.thread = std.Thread.spawn(.{}, workerEntry, .{self}) catch {
            // Fallback: run inline if thread spawning fails.
            workerEntry(self);
            return;
        };
    }

    fn workerEntry(self: *NetworkJob) void {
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

    fn runApplyHosts(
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

    fn runResolveConflict(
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

    fn runRemoveRule(self: *NetworkJob, rule_id: []const u8) void {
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

const ApprovalsJob = struct {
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

        fn deinit(self: *Task, allocator: std.mem.Allocator) void {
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

        fn deinit(self: *Result, allocator: std.mem.Allocator) void {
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

    fn deinit(self: *ApprovalsJob) void {
        if (self.thread) |thread| {
            thread.join();
            self.thread = null;
        }
        self.task.deinit(self.allocator);
        self.result.deinit(self.allocator);
        self.allocator.free(self.sandbox_name);
        self.allocator.destroy(self);
    }

    fn start(self: *ApprovalsJob) void {
        self.thread = std.Thread.spawn(.{}, workerEntry, .{self}) catch {
            workerEntry(self);
            return;
        };
    }

    fn workerEntry(self: *ApprovalsJob) void {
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

    fn runQuickAllow(self: *ApprovalsJob, host: []const u8) void {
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

    fn runConfirmQuick(self: *ApprovalsJob, host: []const u8, targets: []const policy.ConflictRemovalTarget) void {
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

    fn allocatorFor(self: *SessionDialogs, host: *tui.session.DialogHost) std.mem.Allocator {
        if (self.allocator == null) self.allocator = host.allocator;
        return host.allocator;
    }

    fn clearQuick(self: *SessionDialogs) void {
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

    fn pushDiagnostic(self: *SessionDialogs, host: *tui.session.DialogHost, text: []const u8) void {
        self.ensureNotifs(host) catch return;
        if (self.notifs) |*dialog| dialog.pushDiagnostic(text, 0) catch {};
    }

    fn setBlockedHosts(self: *SessionDialogs, host: *tui.session.DialogHost, count: u32) void {
        _ = self;
        var counts = host.menu_model.counts;
        counts.blocked_hosts = count;
        host.menu_model.setCounts(counts);
    }

    fn syncBlockedHostsFromDialog(self: *SessionDialogs, host: *tui.session.DialogHost) void {
        if (self.network) |*dialog| self.setBlockedHosts(host, dialog.blockedHostCount());
    }

    fn noteApprovalResponse(self: *SessionDialogs, host: *tui.session.DialogHost, open_approvals: usize) void {
        _ = self;
        host.recordApprovalResponse(open_approvals);
    }

    fn ensureNotifs(self: *SessionDialogs, host: *tui.session.DialogHost) Error!void {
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

    fn ensureNetwork(self: *SessionDialogs, host: *tui.session.DialogHost) Error!void {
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

    fn spawnNetworkJob(self: *SessionDialogs, host: *tui.session.DialogHost, task: NetworkJob.Task, initial_msg: []const u8) void {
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

    fn spawnApprovalsJob(self: *SessionDialogs, host: *tui.session.DialogHost, task: ApprovalsJob.Task, initial_msg: []const u8) void {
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

    fn applySnapshotToNetwork(dialog: *NetworkDialog, snap: *NetworkSnapshot, clear_feedback: bool) void {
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
            dialog.approvals.replaceFromOwnedApprovals(items) catch {};
        }
        if (snap.first_error) |msg| {
            dialog.setError(msg) catch {};
        }
    }

    fn finishNetworkJob(self: *SessionDialogs, host: *tui.session.DialogHost, job: *NetworkJob) void {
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
                        dialog.setDecisionSuccess(r.decision, r.succeeded_hosts.items[0]) catch {};
                        if (r.from_manual and !detached) {
                            dialog.layer = .root;
                            dialog.manual_len = 0;
                            @memset(&dialog.manual_buf, 0);
                        }
                    } else if (r.first_detail) |detail| {
                        dialog.setError(detail) catch {};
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
                            if (success_raw) |text| dialog.setSuccess(text) catch {};
                        } else {
                            const detail = r.first_detail orelse "failed";
                            if (std.fmt.allocPrint(dialog.allocator, "{s} ({d} failed): {s}", .{ summary, r.failed, detail })) |err_raw| {
                                defer dialog.allocator.free(err_raw);
                                dialog.setBatchFeedback(success_raw, err_raw, null) catch {};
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
                    dialog.setError(msg) catch {};
                    refreshed_any = false;
                }
                if (!detached) {
                    if (refreshed_any) {
                        if (policy.findOppositeSandboxRules(dialog.allocator, dialog.rules, dialog.sandbox_name, r.host, r.decision)) |fresh_opp| {
                            defer dialog.allocator.free(fresh_opp);
                            if (fresh_opp.len > 0) {
                                dialog.openConflictConfirm(r.host, r.decision, fresh_opp, false, r.conflict_message) catch {};
                            } else {
                                dialog.openConflictConfirm(r.host, r.decision, &.{}, true, r.conflict_message) catch {};
                            }
                        } else |_| {
                            dialog.openConflictConfirm(r.host, r.decision, &.{}, true, r.conflict_message) catch {};
                        }
                    } else {
                        dialog.openConflictConfirm(r.host, r.decision, &.{}, true, r.conflict_message) catch {};
                    }
                }
                self.syncBlockedHostsFromDialog(host);
            },
            .conflict_resolved => |*r| {
                dialog.clearPending();
                dialog.layer = .root;
                if (r.err) |err| {
                    dialog.applyOperationError(err, r.backend_message) catch {};
                } else {
                    _ = dialog.removeCheckedHost(r.host);
                    if (r.snapshot) |*snap| applySnapshotToNetwork(dialog, snap, false);
                    dialog.setDecisionSuccess(r.decision, r.host) catch {};
                }
                self.syncBlockedHostsFromDialog(host);
            },
            .rule_removed => |*r| {
                dialog.clearPending();
                dialog.layer = .root;
                if (r.err) |err| {
                    dialog.applyOperationError(err, r.backend_message) catch {};
                } else {
                    if (r.snapshot) |*snap| applySnapshotToNetwork(dialog, snap, false);
                    dialog.setSuccess("\u{2713} Removed rule") catch {};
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

    fn finishApprovalsJob(self: *SessionDialogs, host: *tui.session.DialogHost, job: *ApprovalsJob) void {
        defer job.deinit();
        const dialog = if (self.notifs) |*d| d else return;
        dialog.loading.clear();
        const detached = job.detached;

        switch (job.result) {
            .none => {},
            .approvals_loaded => |*r| {
                if (r.items) |items| {
                    r.items = null;
                    dialog.approvals.replaceFromOwnedApprovals(items) catch {};
                } else if (r.err_msg) |msg| {
                    dialog.approvals.setExternalError(msg) catch {};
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
                    dialog.approvals.setExternalSuccess(msg) catch {};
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
                                self.quick_opposite.ensureTotalCapacity(alloc, opp.len) catch {};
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
                dialog.approvals.setExternalError(msg) catch {};
            },
        }
    }

    fn open(self: *SessionDialogs, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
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
                        dialog.loadFromBackend(host.backend) catch {};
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
                        dialog.refreshFromBackend(host.backend) catch {};
                        self.syncBlockedHostsFromDialog(host);
                    }
                }
            },
            else => {},
        }
    }

    fn close(self: *SessionDialogs, kind: tui.focus.DialogKind) void {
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

    fn startAsyncNetworkDecision(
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
                dialog.setError(validationMessage(err)) catch {};
                return;
            };
            const opposite = policy.findOppositeSandboxRules(alloc, dialog.rules, dialog.sandbox_name, raw_host, decision) catch return;
            defer alloc.free(opposite);
            if (opposite.len > 0) {
                dialog.openConflictConfirm(raw_host, decision, opposite, false, null) catch {};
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
                dialog.openConflictConfirm(collected.items[0], decision, first_opp, false, null) catch {};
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

    fn startAsyncNetworkConfirm(self: *SessionDialogs, host: *tui.session.DialogHost, dialog: *NetworkDialog) void {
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
                    dialog.applyOperationError(error.NonRemovableRule, null) catch {};
                    return;
                }
                const id = rule.id orelse {
                    dialog.clearPending();
                    dialog.layer = .root;
                    dialog.applyOperationError(error.InvalidRuleId, null) catch {};
                    return;
                };
                security.input.validatePolicyRuleId(id) catch {
                    dialog.clearPending();
                    dialog.layer = .root;
                    dialog.applyOperationError(error.InvalidRuleId, null) catch {};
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
                    dialog.applyOperationError(err, null) catch {};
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

    fn startAsyncNetworkApprovalRespond(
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

    fn startAsyncNotifsApprovalRespond(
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

    fn startAsyncQuickConfirm(self: *SessionDialogs, host: *tui.session.DialogHost) void {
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

    fn quickAllowCallback(ctx: ?*anyopaque, host_name: []const u8) void {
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

    fn loadQuickPoliciesAndOpposite(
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

    fn startQuickAllow(self: *SessionDialogs, host: *tui.session.DialogHost, host_name: []const u8) void {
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

    fn confirmQuick(self: *SessionDialogs, host: *tui.session.DialogHost) void {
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

    fn key(self: *SessionDialogs, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, vkey: vaxis.Key) void {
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
                    }) catch {};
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
                    dialog.handleKey(nkey, .host_user_key, host.backend) catch {};
                    if (dialog.approvals.responseCount() != before) {
                        self.noteApprovalResponse(host, dialog.approvals.count());
                    }
                    self.syncBlockedHostsFromDialog(host);
                }
            },
            else => {},
        }
    }

    fn paste(self: *SessionDialogs, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, text: []const u8) void {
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
    fn event(self: *SessionDialogs, host: *tui.session.DialogHost, ev: *const sandbox.backend.Event) void {
        const is_blocked = std.mem.eql(u8, ev.event_type, "network.blocked") or
            (std.mem.eql(u8, ev.event_type, "policy.network") and
                if (ev.action) |action| std.mem.eql(u8, action, "blocked") else false);
        if (!is_blocked) return;
        const raw_host = ev.host orelse "<unknown>";
        if (self.network) |*network_dialog| {
            network_dialog.applyLiveBlockedEvent(raw_host, ev.count, ev.message) catch {};
            if (self.open_dialog == .network) host.needs_redraw = true;
        }
        self.ensureNotifs(host) catch return;
        if (self.notifs) |*dialog| {
            const had_len = dialog.feed.len;
            dialog.setUnreadCount(@intCast(@min(host.worker.summary().unread_count, std.math.maxInt(u32))));
            dialog.pushBlocked(raw_host, ev.seq orelse 0, ev.message) catch {};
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
    fn syncLiveDialogs(self: *SessionDialogs, host: *tui.session.DialogHost, summary: sandbox.resync.Summary) void {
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

    fn tick(self: *SessionDialogs, host: *tui.session.DialogHost) void {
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

    fn draw(self: *SessionDialogs, host: *tui.session.DialogHost, win: vaxis.Window, kind: tui.focus.DialogKind) bool {
        switch (kind) {
            .approvals => {
                if (self.approvals_job) |job| {
                    if (self.notifs) |*dialog| {
                        job.progress.syncToDisplay(&dialog.loading, host.now_ms);
                    }
                    host.dialog_busy = true;
                }
                if (self.pending_quick_host != null) {
                    drawQuickConfirm(self, host, win) catch {};
                    return true;
                }
                if (self.notifs_renderer) |*renderer| {
                    if (self.notifs) |*dialog| {
                        renderer.drawIntoWindow(win, dialog) catch {};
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
                        renderer.drawIntoWindow(win, dialog) catch {};
                        return true;
                    }
                }
                return false;
            },
            else => return false,
        }
    }

    fn drawQuickConfirm(self: *SessionDialogs, host: *tui.session.DialogHost, win: vaxis.Window) Error!void {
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

    fn layer(self: *SessionDialogs, kind: tui.focus.DialogKind) tui.focus.DialogLayer {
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

    fn escapeSublayer(self: *SessionDialogs, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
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

    fn plainChar(vkey: vaxis.Key) ?u8 {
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

    fn mapKey(vkey: vaxis.Key) ?Key {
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

    fn mapNotifsKey(vkey: vaxis.Key) ?notifs_dialog.Key {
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

    fn openVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        const self: *SessionDialogs = @ptrCast(@alignCast(ctx.?));
        self.open(host, kind);
    }
    fn closeVtable(ctx: ?*anyopaque, kind: tui.focus.DialogKind) void {
        const self: *SessionDialogs = @ptrCast(@alignCast(ctx.?));
        self.close(kind);
    }
    fn keyVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, vkey: vaxis.Key) void {
        const self: *SessionDialogs = @ptrCast(@alignCast(ctx.?));
        self.key(host, kind, vkey);
    }
    fn pasteVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind, text: []const u8) void {
        const self: *SessionDialogs = @ptrCast(@alignCast(ctx.?));
        self.paste(host, kind, text);
    }
    fn eventVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, ev: *const sandbox.backend.Event) void {
        const self: *SessionDialogs = @ptrCast(@alignCast(ctx.?));
        self.event(host, ev);
    }
    fn drawVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, win: vaxis.Window, kind: tui.focus.DialogKind) bool {
        const self: *SessionDialogs = @ptrCast(@alignCast(ctx.?));
        return self.draw(host, win, kind);
    }
    fn layerVtable(ctx: ?*anyopaque, kind: tui.focus.DialogKind) tui.focus.DialogLayer {
        const self: *SessionDialogs = @ptrCast(@alignCast(ctx.?));
        return self.layer(kind);
    }
    fn escapeVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost, kind: tui.focus.DialogKind) void {
        const self: *SessionDialogs = @ptrCast(@alignCast(ctx.?));
        self.escapeSublayer(host, kind);
    }
    fn tickVtable(ctx: ?*anyopaque, host: *tui.session.DialogHost) void {
        const self: *SessionDialogs = @ptrCast(@alignCast(ctx.?));
        self.tick(host);
    }
    fn shutdownVtable(ctx: ?*anyopaque) void {
        const self: *SessionDialogs = @ptrCast(@alignCast(ctx.?));
        self.shutdown();
    }
};

fn readFixture(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(1024 * 1024));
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

fn gatherScreen(allocator: std.mem.Allocator, screen: *vaxis.Screen) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (0..screen.height) |row| {
        var col: u16 = 0;
        while (col < screen.width) : (col += 1) {
            const cell = screen.readCell(col, @intCast(row)).?;
            if (cell.char.grapheme.len > 0) try out.appendSlice(allocator, cell.char.grapheme);
            if (cell.char.width == 2) col += 1;
        }
        try out.append(allocator, '\n');
    }
    return out.toOwnedSlice(allocator);
}

fn screenRowContaining(allocator: std.mem.Allocator, screen: *vaxis.Screen, needle: []const u8) !?u16 {
    var row_buf: std.ArrayList(u8) = .empty;
    defer row_buf.deinit(allocator);
    for (0..screen.height) |row| {
        row_buf.clearRetainingCapacity();
        var col: u16 = 0;
        while (col < screen.width) : (col += 1) {
            const cell = screen.readCell(col, @intCast(row)).?;
            if (cell.char.grapheme.len > 0) try row_buf.appendSlice(allocator, cell.char.grapheme);
            if (cell.char.width == 2) col += 1;
        }
        if (std.mem.indexOf(u8, row_buf.items, needle) != null) return @intCast(row);
    }
    return null;
}

fn screenRowText(allocator: std.mem.Allocator, screen: *vaxis.Screen, row: u16) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var col: u16 = 0;
    while (col < screen.width) : (col += 1) {
        const cell = screen.readCell(col, row).?;
        if (cell.char.grapheme.len > 0) try out.appendSlice(allocator, cell.char.grapheme);
        if (cell.char.width == 2) col += 1;
    }
    return out.toOwnedSlice(allocator);
}

fn screenRowHasStyledAscii(screen: *vaxis.Screen, row: u16, needle: []const u8, fg: tui.tokens.Rgb) bool {
    if (needle.len == 0 or needle.len > screen.width) return false;
    var start_col: u16 = 0;
    while (start_col + needle.len <= screen.width) : (start_col += 1) {
        var matched = true;
        for (needle, 0..) |byte, i| {
            const cell = screen.readCell(start_col + @as(u16, @intCast(i)), row) orelse {
                matched = false;
                break;
            };
            if (cell.char.width != 1 or cell.char.grapheme.len != 1 or cell.char.grapheme[0] != byte or
                !cell.style.fg.eql(fg.toVaxis()))
            {
                matched = false;
                break;
            }
        }
        if (matched) return true;
    }
    return false;
}

fn expectCellSafe(grapheme: []const u8) !void {
    try std.testing.expect(std.unicode.utf8ValidateSlice(grapheme));
    try std.testing.expect(std.mem.indexOfScalar(u8, grapheme, 0x1b) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, grapheme, 0x07) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, grapheme, '\n') == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, grapheme, '\r') == null);
    try std.testing.expect(std.mem.indexOf(u8, grapheme, "\u{202E}") == null);
    try std.testing.expect(std.mem.indexOf(u8, grapheme, "hijack") == null);
}

test "NET-POL-001.I7 NetworkDialog entry refresh loads policy ls, log and approvals" {
    // @test(NET-POL-001.I7#f2e474de)
    // @test(NET-POL-001.I6#0650faca)
    const allocator = std.testing.allocator;
    const ls_json = try readFixture(allocator, "testdata/sbx/json/real_v054_policy_ls.json");
    defer allocator.free(ls_json);
    const log_json = try readFixture(allocator, "testdata/sbx/json/real_v054_policy_log.json");
    defer allocator.free(log_json);
    const apr_json = try readFixture(allocator, "testdata/sbx/json/real_v054_approval_ls.json");
    defer allocator.free(apr_json);

    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = ls_json,
        .policy_log_json = log_json,
        .approvals_json = apr_json,
    });
    var dialog = try NetworkDialog.init(allocator, "opencode-capsilo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(fake.asBackend());
    try std.testing.expectEqual(@as(usize, 1), fake.policy_list_calls);
    try std.testing.expectEqual(@as(usize, 1), fake.network_log_loads);
    try std.testing.expectEqual(@as(usize, 1), fake.approval_list_calls);
    try std.testing.expectEqual(@as(usize, 6), dialog.connections.len);
    try std.testing.expectEqual(@as(usize, 6), dialog.rules.len);
    try std.testing.expectEqual(@as(usize, 6), dialog.connectionCount());
    try std.testing.expectEqual(@as(usize, 0), fake.allow_calls + fake.deny_calls + fake.rule_removals);
    try std.testing.expectEqual(Layer.root, dialog.layer);
}

test "NET-POL-001.I8 NetworkDialog Tab/filter/navigation and scope rules" {
    // @test(NET-POL-001.I8#e9c74b12)
    const allocator = std.testing.allocator;
    const log_json = try readFixture(allocator, "testdata/sbx/json/policy_log.json");
    defer allocator.free(log_json);
    const ls_json = try readFixture(allocator, "testdata/sbx/json/policy_ls.json");
    defer allocator.free(ls_json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_json,
        .policy_ls_json = ls_json,
    });
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try std.testing.expectEqual(Section.connections, dialog.section);
    try std.testing.expectEqual(@as(usize, 3), dialog.connectionCount());
    try std.testing.expectEqualStrings("api.example.com", dialog.selectedConnection().?.host);

    try dialog.handleKey(.{ .char = 'f' }, .host_user_key, sx);
    try std.testing.expectEqual(ConnectionFilter.blocked, dialog.filter);
    try std.testing.expectEqual(@as(usize, 2), dialog.connectionCount());
    try std.testing.expectEqualStrings("registry.npmjs.org", dialog.selectedConnection().?.host);
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), dialog.selected_connection);
    try std.testing.expectEqualStrings("ads.example.com", dialog.selectedConnection().?.host);
    try dialog.handleKey(.{ .char = 'f' }, .host_user_key, sx);
    try std.testing.expectEqual(ConnectionFilter.allowed, dialog.filter);
    try std.testing.expectEqual(@as(usize, 1), dialog.connectionCount());
    try std.testing.expectEqual(@as(usize, 0), dialog.selected_connection);
    try std.testing.expectEqualStrings("api.example.com", dialog.selectedConnection().?.host);
    try dialog.handleKey(.{ .char = 'f' }, .host_user_key, sx);
    try std.testing.expectEqual(ConnectionFilter.all, dialog.filter);
    try std.testing.expectEqual(@as(usize, 3), dialog.connectionCount());

    try dialog.handleKey(.tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.rules, dialog.section);
    try dialog.handleKey(.down, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), dialog.selected_rule);
    try dialog.handleKey(.up, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 0), dialog.selected_rule);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.approvals, dialog.section);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.connections, dialog.section);
}

test "NET-POL-001.S1 S2 allow and deny selected connection host refresh all views" {
    // @test(NET-POL-001.S1#b9ae69c5)
    // @test(NET-POL-001.S2#92b4d3dc)
    // @test(NET-POL-001.I1#3f7471d6)
    // @test(NET-POL-001.I2#25cfe3cc)
    // @test(NET-POL-001.I3#6b8b9d92)
    const allocator = std.testing.allocator;
    const log_json = try readFixture(allocator, "testdata/sbx/json/policy_log.json");
    defer allocator.free(log_json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .policy_log_json = log_json });
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try std.testing.expectEqual(@as(usize, 1), fake.policy_list_calls);
    try std.testing.expectEqual(@as(usize, 1), fake.network_log_loads);
    try std.testing.expectEqual(@as(usize, 1), fake.approval_list_calls);

    try dialog.handleKey(.{ .char = 'f' }, .host_user_key, sx);
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 0), fake.deny_calls);
    try std.testing.expectEqualStrings("registry.npmjs.org", fake.lastHost());
    try std.testing.expectEqualStrings("claude-demo", fake.lastSandbox());
    try std.testing.expectEqual(@as(usize, 2), fake.policy_list_calls);
    try std.testing.expectEqual(@as(usize, 2), fake.network_log_loads);
    try std.testing.expectEqual(@as(usize, 2), fake.approval_list_calls);

    try dialog.handleKey(.{ .char = 'f' }, .host_user_key, sx);
    try dialog.handleKey(.{ .char = 'f' }, .host_user_key, sx);
    try dialog.handleKey(.{ .char = 'b' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), fake.deny_calls);
    try std.testing.expectEqualStrings("api.example.com", fake.lastHost());
    try std.testing.expectEqual(@as(usize, 3), fake.policy_list_calls);
    try std.testing.expectEqual(@as(usize, 3), fake.network_log_loads);
    try std.testing.expectEqual(@as(usize, 3), fake.approval_list_calls);
}

test "NET-POL-001.S3 E2 conflict confirm removes opposite rule and retries allow" {
    // @test(NET-POL-001.S3#daa9da5f)
    // @test(NET-POL-001.E2#7acc63a5)
    // @test(NET-POL-001.I4#a3e5e0fb)
    // @test(NET-POL-001.I5#5f8c6eb9)
    const allocator = std.testing.allocator;
    const ls_json = try readFixture(allocator, "testdata/sbx/json/policy_ls.json");
    defer allocator.free(ls_json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .policy_ls_json = ls_json });
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);

    try dialog.handleKey(.{ .char = 'm' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.sub_form, dialog.layer);
    for ("api.example.com") |ch| try dialog.handleKey(.{ .char = ch }, .host_user_key, sx);
    try dialog.handleKey(.enter, .host_user_key, sx);
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    try std.testing.expectEqual(@as(usize, 0), fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);
    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expectEqual(@as(usize, 1), fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 1), fake.allow_calls);
    try std.testing.expectEqualStrings("api.example.com", fake.lastHost());
    try std.testing.expectEqual(@as(usize, 2), fake.policy_list_calls);
}

test "NET-POL-001.E1 manual entry rejects invalid hosts inline without backend calls" {
    // @test(NET-POL-001.E1#49fd0345)
    // @test(NET-POL-001.I3#6b8b9d92)
    // @test(NET-POL-001.I8#e9c74b12)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{});
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.handleKey(.{ .char = 'm' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.sub_form, dialog.layer);
    for ("-bad") |ch| try dialog.handleKey(.{ .char = ch }, .host_user_key, sx);
    try dialog.handleKey(.enter, .host_user_key, sx);
    try std.testing.expectEqual(Layer.sub_form, dialog.layer);
    try std.testing.expect(dialog.inlineError() != null);
    try std.testing.expectEqual(@as(usize, 0), fake.allow_calls + fake.deny_calls);
    try dialog.handleKey(.escape, .host_user_key, sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expect(dialog.inlineError() == null);

    try dialog.handleKey(.{ .char = 'm' }, .host_user_key, sx);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try std.testing.expectEqual(sandbox.backend.Decision.deny, dialog.manual_mode);
    for ("ads.example.com") |ch| try dialog.handleKey(.{ .char = ch }, .host_user_key, sx);
    try dialog.handleKey(.enter, .host_user_key, sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expectEqual(@as(usize, 1), fake.deny_calls);
    try std.testing.expectEqualStrings("ads.example.com", fake.lastHost());
}

test "NET-POL-001.I8 NetworkDialog refuses non-removable rules and confirms removable rule removal" {
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-POL-001.I4#a3e5e0fb)
    // @test(NET-POL-001.I5#5f8c6eb9)
    const allocator = std.testing.allocator;
    const ls_json = try readFixture(allocator, "testdata/sbx/json/real_v054_policy_ls.json");
    defer allocator.free(ls_json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .policy_ls_json = ls_json });
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "opencode-perithek");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.rules, dialog.section);

    var kit_index: ?usize = null;
    var added_index: ?usize = null;
    var fs_index: ?usize = null;
    var global_deny_index: ?usize = null;
    for (dialog.rules, 0..) |*rule, idx| {
        if (rule.provenance) |prov| {
            if (prov.created_via) |via| {
                if (std.mem.eql(u8, via, "provisioned")) kit_index = idx;
            }
        }
        if (rule.editable and std.mem.eql(u8, rule.resource_type, "network")) added_index = idx;
        if (std.mem.eql(u8, rule.resource_type, "filesystem:read")) fs_index = idx;
        if (std.mem.eql(u8, rule.decision, "deny") and std.mem.eql(u8, rule.resource_type, "network")) global_deny_index = idx;
    }
    try std.testing.expect(kit_index != null and added_index != null and fs_index != null and global_deny_index != null);

    dialog.selected_rule = kit_index.?;
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expect(std.mem.indexOf(u8, dialog.inlineError().?, "kit") != null);

    dialog.selected_rule = fs_index.?;
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, sx);
    try std.testing.expect(std.mem.indexOf(u8, dialog.inlineError().?, "not removable") != null);

    dialog.selected_rule = global_deny_index.?;
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, sx);
    try std.testing.expect(std.mem.indexOf(u8, dialog.inlineError().?, "global") != null);
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);

    dialog.selected_rule = added_index.?;
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    try dialog.handleKey(.{ .char = 'n' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    try dialog.handleKey(.enter, .host_user_key, sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expectEqual(@as(usize, 1), fake.rule_removals);
}

test "NET-POL-001.I8 NetworkDialog approvals section delegates Left/Right/y/x" {
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-POL-001.E2#7acc63a5)
    const allocator = std.testing.allocator;
    const apr_json = try readFixture(allocator, "testdata/sbx/json/real_v054_approval_ls.json");
    defer allocator.free(apr_json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = apr_json });
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-capsilo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.approvals, dialog.section);
    try std.testing.expectEqual(@as(usize, 2), dialog.approvals.count());
    try dialog.handleKey(.right, .host_user_key, sx);
    try dialog.handleKey(.left, .host_user_key, sx);
    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), fake.approval_responses);
    try std.testing.expectEqual(@as(usize, 1), dialog.approvals.count());
    try dialog.handleKey(.{ .char = 'x' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 2), fake.approval_responses);
    try std.testing.expectEqual(@as(usize, 0), dialog.approvals.count());
}

test "NET-POL-001.I6 I8 NetworkDialog rejects non-host origins at handleKey top in every layer" {
    // @test(NET-POL-001.I6#0650faca)
    // @test(NET-POL-001.I8#e9c74b12)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{});
    const sx = fake.asBackend();
    const origins = [_]security.authz.Origin{ .daemon_event, .agent_pty_output, .automatic_timer };
    const keys = [_]Key{
        .tab,
        .{ .char = 'f' },
        .{ .char = 'a' },
        .{ .char = 'b' },
        .{ .char = 'm' },
        .{ .char = 'r' },
        .space,
        .{ .char = ' ' },
        .{ .char = 'A' },
        .enter,
        .escape,
    };
    for (origins) |origin| {
        var dialog = try NetworkDialog.init(allocator, "claude-demo");
        defer dialog.deinit();
        for ([_]Layer{ .root, .sub_form, .confirm }) |layer| {
            dialog.layer = layer;
            for (keys) |key| {
                try std.testing.expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(key, origin, sx));
                try std.testing.expectEqual(layer, dialog.layer);
                try std.testing.expectEqual(@as(usize, 0), fake.allow_calls + fake.deny_calls + fake.rule_removals);
            }
        }
    }
}

test "NET-POL-001.I4 renderer sanitizes every field with tokens, shadows, wide graphemes and bounds" {
    // @test(NET-POL-001.I4#a3e5e0fb)
    // @test(NET-POL-001.E1#49fd0345)
    const allocator = std.testing.allocator;
    const log_json =
        "{\"allowed\":[{\"host\":\"wide \\u65e5\\u672c\\u8a9e \\ud83d\\ude80 \\u001b]2;hijack\\u0007.example.com\\u202e\",\"count\":7,\"proxy_type\":\"forward\"}]," ++
        "\"blocked\":[{\"host\":\"evil\\u001b[31m.example.com\\u202e\",\"reason\":\"bad\\u001b]2;hijack\\u0007\",\"count\":2}]}";
    const ls_json =
        "{\"rules\":[{\"id\":\"rule-42\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"wide \\u65e5\\u672c\\u8a9e\\ud83d\\ude80.example.com\"],\"editable\":true,\"provenance\":{\"created_via\":\"added\"}}," ++
        "{\"id\":\"global-deny\",\"scope\":\"global\",\"resource_type\":\"network\",\"decision\":\"deny\",\"resources\":[\"wide \\u65e5\\u672c\\u8a9e\\ud83d\\ude80.example.com\"],\"editable\":false}]}";
    const apr_json =
        "[{\"id\":\"apr-ui\",\"title\":\"wide \\u65e5\\u672c\\u8a9e \\ud83d\\ude80 \\u001b]2;hijack\\u0007\\u202e title\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"opt-allow\",\"label\":\"Allow \\u65e5\\u672c\\u8a9e\"},{\"id\":\"opt-dismiss\",\"label\":\"Dismiss\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_json,
        .policy_ls_json = ls_json,
        .approvals_json = apr_json,
    });
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(fake.asBackend());

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 30, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    var renderer = NetworkDialogRenderer.init(allocator);
    defer renderer.deinit();
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);

    const border_cell = screen.readCell(0, 0).?;
    try std.testing.expectEqual(tui.tokens.dialog_border_color.toVaxis(), border_cell.style.fg);
    const interior = screen.readCell(1, 1).?;
    try std.testing.expectEqual(tui.tokens.dialog_bg_color.toVaxis(), interior.style.bg);

    var found_wide = false;
    var found_warning = false;
    var found_danger = false;
    var found_success = false;
    var found_shadow = false;
    var found_sandbox = false;
    var found_global = false;
    var found_allowed_text = false;
    var row_buf: [4096]u8 = undefined;
    for (0..2) |phase| {
        if (phase == 1) {
            dialog.section = .rules;
            dialog.selected_rule = 0;
            try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
        }
        for (0..screen.height) |row_usize| {
            const row: u16 = @intCast(row_usize);
            var used: usize = 0;
            for (0..screen.width) |col_usize| {
                const col: u16 = @intCast(col_usize);
                const cell = screen.readCell(col, row).?;
                const grapheme = cell.char.grapheme;
                try expectCellSafe(grapheme);
                if (cell.char.width == 2) {
                    found_wide = true;
                    try std.testing.expect(col + 2 <= screen.width);
                }
                if (cell.style.fg.eql(tui.tokens.warning_color.toVaxis())) found_warning = true;
                if (cell.style.fg.eql(tui.tokens.danger_color.toVaxis())) found_danger = true;
                if (cell.style.fg.eql(tui.tokens.success_color.toVaxis())) found_success = true;
                if (used + grapheme.len <= row_buf.len) {
                    @memcpy(row_buf[used .. used + grapheme.len], grapheme);
                    used += grapheme.len;
                }
            }
            const line = row_buf[0..used];
            if (std.mem.indexOf(u8, line, "shadowed") != null) found_shadow = true;
            if (std.mem.indexOf(u8, line, "[sandbox]") != null) found_sandbox = true;
            if (std.mem.indexOf(u8, line, "[global]") != null) found_global = true;
            if (std.mem.indexOf(u8, line, "allowed x7") != null) found_allowed_text = true;
            try std.testing.expect(std.mem.indexOf(u8, line, "hijack") == null);
        }
    }
    try std.testing.expect(found_wide);
    try std.testing.expect(found_warning);
    try std.testing.expect(found_danger);
    try std.testing.expect(found_success);
    try std.testing.expect(found_shadow);
    try std.testing.expect(found_sandbox);
    try std.testing.expect(found_global);
    try std.testing.expect(found_allowed_text);

    // Confirm modal uses destructive red border and stays safe.
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, fake.asBackend());
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    var screen2 = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
    defer screen2.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen2), &dialog);
    try std.testing.expectEqual(tui.tokens.danger_color.toVaxis(), screen2.readCell(0, 0).?.style.fg);
    for (0..screen2.height) |row_usize| {
        for (0..screen2.width) |col_usize| {
            const cell = screen2.readCell(@intCast(col_usize), @intCast(row_usize)).?;
            try expectCellSafe(cell.char.grapheme);
        }
    }

    // Narrow and wide viewports never overflow.
    const widths = [_]u16{ 1, 2, 3, 4, 5, 6, 8, 10, 16, 24, 40, 80, 160 };
    const heights = [_]u16{ 1, 2, 3, 4, 5, 6, 8, 12, 24 };
    for (widths) |width| {
        for (heights) |height| {
            var small = try vaxis.Screen.init(allocator, .{ .rows = height, .cols = width, .x_pixel = 0, .y_pixel = 0 });
            defer small.deinit(allocator);
            try renderer.drawIntoWindow(rootWindow(&small), &dialog);
            for (0..small.height) |row_usize| {
                for (0..small.width) |col_usize| {
                    const cell = small.readCell(@intCast(col_usize), @intCast(row_usize)).?;
                    try expectCellSafe(cell.char.grapheme);
                    if (cell.char.width == 2) try std.testing.expect(col_usize + 2 <= small.width);
                }
            }
        }
    }
}

test "NET-POL-001.I8 renderer uses rounded tabbed modal with padding, scroll indicator and context footers" {
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-POL-001.I4#a3e5e0fb)
    const allocator = std.testing.allocator;
    var log_buf: std.ArrayList(u8) = .empty;
    defer log_buf.deinit(allocator);
    try log_buf.appendSlice(allocator, "{\"updated_at\":null,\"allowed\":[],\"blocked\":[");
    for (0..19) |i| {
        if (i > 0) try log_buf.append(allocator, ',');
        const host = try std.fmt.allocPrint(allocator, "host{d}.example.com", .{i});
        defer allocator.free(host);
        const entry = try std.fmt.allocPrint(allocator, "{{\"host\":\"{s}\",\"count\":1,\"reason\":\"denied\"}}", .{host});
        defer allocator.free(entry);
        try log_buf.appendSlice(allocator, entry);
    }
    try log_buf.appendSlice(allocator, "]}");
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_buf.items,
        .policy_ls_json = "{\"rules\":[]}",
        .approvals_json = "[]",
    });
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(fake.asBackend());

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 90, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    var renderer = NetworkDialogRenderer.init(allocator);
    defer renderer.deinit();

    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expectEqualStrings("\u{256D}", screen.readCell(0, 0).?.char.grapheme);
    try std.testing.expectEqualStrings("\u{256E}", screen.readCell(89, 0).?.char.grapheme);
    try std.testing.expectEqualStrings("\u{2570}", screen.readCell(0, 19).?.char.grapheme);
    try std.testing.expectEqualStrings("\u{256F}", screen.readCell(89, 19).?.char.grapheme);
    // 2-column inner padding: column 1 is blank, header starts at column 2.
    try std.testing.expectEqualStrings(" ", screen.readCell(1, 1).?.char.grapheme);
    try std.testing.expect(!std.mem.eql(u8, " ", screen.readCell(2, 1).?.char.grapheme));
    const conn_text = try gatherScreen(allocator, &screen);
    defer allocator.free(conn_text);
    try std.testing.expect(std.mem.indexOf(u8, conn_text, "[ Connections (19) ]") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn_text, "Active Rules (0)") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn_text, "Approvals (0)") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn_text, "1-14 / 19") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn_text, "Space check \u{00B7} Shift+A all \u{00B7} a allow \u{00B7} b deny") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn_text, "Esc close") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn_text, "> [ ] host0.example.com") != null);

    // Active Rules tab footer and single cursor.
    try dialog.handleKey(.tab, .host_user_key, fake.asBackend());
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const rules_text = try gatherScreen(allocator, &screen);
    defer allocator.free(rules_text);
    try std.testing.expect(std.mem.indexOf(u8, rules_text, "Tab tab \u{00B7} j/k move \u{00B7} m manual \u{00B7} r remove \u{00B7} Esc close") != null);

    // Approvals tab footer.
    try dialog.handleKey(.tab, .host_user_key, fake.asBackend());
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const apr_text = try gatherScreen(allocator, &screen);
    defer allocator.free(apr_text);
    try std.testing.expect(std.mem.indexOf(u8, apr_text, "Space check \u{00B7} Shift+A all \u{00B7} \u{2190}/\u{2192} \u{00B7} y/Enter approve \u{00B7} x dismiss") != null);
    try std.testing.expect(std.mem.indexOf(u8, apr_text, "Esc close") != null);
}

test "NET-POL-001.S1 S2 renderer shows success feedback line and live [ALLOWED]/[DENIED] badges" {
    // @test(NET-POL-001.S1#b9ae69c5)
    // @test(NET-POL-001.S2#92b4d3dc)
    // @test(NET-POL-001.I4#a3e5e0fb)
    const allocator = std.testing.allocator;
    const log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[{\"host\":\"api.example.com\",\"count\":2,\"reason\":\"denied\"},{\"host\":\"evil.example.com\",\"count\":1,\"reason\":\"denied\"},{\"host\":\"neutral.example.com\",\"count\":1,\"reason\":\"denied\"}]}";
    const ls_json = "{\"rules\":[" ++
        "{\"id\":\"11111111-2222-3333-4444-555555555555\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"api.example.com\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}," ++
        "{\"id\":\"deny-2222\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"deny\",\"resources\":[\"evil.example.com\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}]}";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_json,
        .policy_ls_json = ls_json,
        .approvals_json = "[]",
    });
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(fake.asBackend());

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 22, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    var renderer = NetworkDialogRenderer.init(allocator);
    defer renderer.deinit();
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);

    var row_buf: [4096]u8 = undefined;
    var allowed_badge = false;
    var denied_badge = false;
    var allowed_green = false;
    var denied_red = false;
    for (0..screen.height) |row_usize| {
        const row: u16 = @intCast(row_usize);
        var used: usize = 0;
        for (0..screen.width) |col| {
            const cell = screen.readCell(@intCast(col), row).?;
            const g = cell.char.grapheme;
            if (used + g.len <= row_buf.len) {
                @memcpy(row_buf[used .. used + g.len], g);
                used += g.len;
            }
            if (cell.style.fg.eql(tui.tokens.success_color.toVaxis())) allowed_green = true;
            if (cell.style.fg.eql(tui.tokens.danger_color.toVaxis())) denied_red = true;
        }
        const line = row_buf[0..used];
        if (std.mem.indexOf(u8, line, "[ALLOWED]") != null) allowed_badge = true;
        if (std.mem.indexOf(u8, line, "[DENIED]") != null) denied_badge = true;
    }
    try std.testing.expect(allowed_badge);
    try std.testing.expect(denied_badge);
    try std.testing.expect(allowed_green);
    try std.testing.expect(denied_red);

    // Pressing `a` sets green success feedback visible in dedicated status line.
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, fake.asBackend());
    try std.testing.expectEqual(@as(usize, 1), fake.allow_calls);
    const success = dialog.success() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("\u{2713} Allowed api.example.com", success);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    var found_success = false;
    var found_footer = false;
    var success_green = false;
    for (0..screen.height) |row_usize| {
        const row: u16 = @intCast(row_usize);
        var used: usize = 0;
        for (0..screen.width) |col| {
            const cell = screen.readCell(@intCast(col), row).?;
            const g = cell.char.grapheme;
            if (used + g.len <= row_buf.len) {
                @memcpy(row_buf[used .. used + g.len], g);
                used += g.len;
            }
            if (cell.style.fg.eql(tui.tokens.success_color.toVaxis())) success_green = true;
        }
        if (std.mem.indexOf(u8, row_buf[0..used], "\u{2713} Allowed api.example.com") != null) found_success = true;
        if (std.mem.indexOf(u8, row_buf[0..used], "Esc close") != null) found_footer = true;
    }
    try std.testing.expect(found_success);
    try std.testing.expect(found_footer);
    try std.testing.expect(success_green);

    // Pressing `b` on a neutral host sets Denied success line.
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, fake.asBackend());
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, fake.asBackend());
    try dialog.handleKey(.{ .char = 'b' }, .host_user_key, fake.asBackend());
    try std.testing.expect(std.mem.indexOf(u8, dialog.success().?, "\u{2713} Denied neutral.example.com") != null);

    // Active Rules drops UUID from primary row and uses compact uppercase scope+decision format.
    try dialog.handleKey(.tab, .host_user_key, fake.asBackend());
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const rules_text = try gatherScreen(allocator, &screen);
    defer allocator.free(rules_text);
    try std.testing.expect(std.mem.indexOf(u8, rules_text, "[sandbox] ALLOW  network  api.example.com") != null);
    try std.testing.expect(std.mem.indexOf(u8, rules_text, "11111111-2222-3333-4444-555555555555") == null);
}

test "NET-POL-001.S1 S2 I4 badges skip default-deny-all and other-sandbox rules and match host:443" {
    // @test(NET-POL-001.S1#b9ae69c5)
    // @test(NET-POL-001.S2#92b4d3dc)
    // @test(NET-POL-001.I4#a3e5e0fb)
    const allocator = std.testing.allocator;
    const log_json = "{\"allowed\":[" ++
        "{\"host\":\"api.example.com\",\"count\":2}," ++
        "{\"host\":\"img.cdn.example.com\",\"count\":1}," ++
        "{\"host\":\"foreign.example.com\",\"count\":1}]," ++
        "\"blocked\":[" ++
        "{\"host\":\"neutral.example.com\",\"count\":1}," ++
        "{\"host\":\"evil.example.com\",\"count\":3}]}";
    const ls_json = "{\"rules\":[" ++
        "{\"id\":\"allow-api\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"api.example.com:443\",\"*.cdn.example.com:443\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}," ++
        "{\"id\":\"deny-evil\",\"scope\":\"global\",\"applies_to\":\"all\",\"resource_type\":\"network\",\"decision\":\"deny\",\"resources\":[\"evil.example.com\"],\"editable\":false,\"status\":\"active\"}," ++
        "{\"id\":\"foreign-allow\",\"scope\":\"sandbox:other-sandbox\",\"applies_to\":\"sandbox:other-sandbox\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"foreign.example.com\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}," ++
        "{\"id\":\"default-deny-all\",\"name\":\"default-deny-all\",\"policy_name\":\"default-deny-all\",\"scope\":\"global\",\"applies_to\":\"all\",\"resource_type\":\"network\",\"decision\":\"deny\",\"resources\":[\"**\"],\"editable\":false,\"status\":\"active\",\"provenance\":{\"created_via\":\"default\"}}]}";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_json,
        .policy_ls_json = ls_json,
        .approvals_json = "[]",
    });
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(fake.asBackend());

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 140, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    var renderer = NetworkDialogRenderer.init(allocator);
    defer renderer.deinit();
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);

    var api_ok = false;
    var cdn_ok = false;
    var foreign_ok = false;
    var neutral_ok = false;
    var evil_ok = false;
    for (0..screen.height) |row_usize| {
        const row: u16 = @intCast(row_usize);
        const line = try screenRowText(allocator, &screen, row);
        defer allocator.free(line);
        if (std.mem.indexOf(u8, line, "api.example.com") != null) {
            api_ok = std.mem.indexOf(u8, line, "[ALLOWED]") != null and
                std.mem.indexOf(u8, line, "[DENIED]") == null and
                std.mem.indexOf(u8, line, "default-deny-all") == null and
                screenRowHasStyledAscii(&screen, row, "[ALLOWED]", tui.tokens.success_color);
        } else if (std.mem.indexOf(u8, line, "img.cdn.example.com") != null) {
            cdn_ok = std.mem.indexOf(u8, line, "[ALLOWED]") != null and
                std.mem.indexOf(u8, line, "[DENIED]") == null and
                screenRowHasStyledAscii(&screen, row, "[ALLOWED]", tui.tokens.success_color);
        } else if (std.mem.indexOf(u8, line, "foreign.example.com") != null) {
            foreign_ok = std.mem.indexOf(u8, line, "[ALLOWED]") == null and
                std.mem.indexOf(u8, line, "[DENIED]") == null;
        } else if (std.mem.indexOf(u8, line, "neutral.example.com") != null) {
            neutral_ok = std.mem.indexOf(u8, line, "[ALLOWED]") == null and
                std.mem.indexOf(u8, line, "[DENIED]") == null and
                std.mem.indexOf(u8, line, "default-deny-all") == null;
        } else if (std.mem.indexOf(u8, line, "evil.example.com") != null) {
            evil_ok = std.mem.indexOf(u8, line, "[DENIED]") != null and
                std.mem.indexOf(u8, line, "[ALLOWED]") == null and
                screenRowHasStyledAscii(&screen, row, "[DENIED]", tui.tokens.danger_color);
        }
    }
    try std.testing.expect(api_ok);
    try std.testing.expect(cdn_ok);
    try std.testing.expect(foreign_ok);
    try std.testing.expect(neutral_ok);
    try std.testing.expect(evil_ok);

    // Active Rules formats deny decisions case-insensitively.
    for (dialog.rules) |*rule| {
        if (rule.id) |id| {
            if (std.mem.eql(u8, id, "deny-evil")) {
                @memcpy(rule.decision[0..4], "DENY");
            }
        }
    }
    dialog.section = .rules;
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const rules_text = try gatherScreen(allocator, &screen);
    defer allocator.free(rules_text);
    try std.testing.expect(std.mem.indexOf(u8, rules_text, "[global] DENY  network  evil.example.com") != null);
}

test "NET-POL-001.I8 I4 narrow modal keeps right border intact on tab row" {
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-POL-001.I4#a3e5e0fb)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = "{\"allowed\":[],\"blocked\":[{\"host\":\"api.example.com\",\"count\":1}]}",
        .policy_ls_json = "{\"rules\":[{\"id\":\"r1\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"api.example.com\"],\"editable\":true,\"status\":\"active\"}]}",
        .approvals_json = "[]",
    });
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(fake.asBackend());

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 12, .cols = 40, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    var renderer = NetworkDialogRenderer.init(allocator);
    defer renderer.deinit();
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expectEqualStrings("\u{2502}", screen.readCell(39, 2).?.char.grapheme);
    try std.testing.expectEqualStrings("\u{2502}", screen.readCell(0, 2).?.char.grapheme);
    try std.testing.expectEqualStrings("\u{256E}", screen.readCell(39, 0).?.char.grapheme);
    try std.testing.expectEqualStrings("\u{256F}", screen.readCell(39, 11).?.char.grapheme);
}

test "NET-POL-001.I8 Active Rules remove success feedback and Enter approves in Approvals tab" {
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-POL-001.S3#daa9da5f)
    const allocator = std.testing.allocator;
    const ls_json = "{\"rules\":[{\"id\":\"rule-rm\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"api.example.com\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}]}";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = ls_json,
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
        .approvals_json = "[{\"id\":\"apr-enter\",\"title\":\"Allow net\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"allow\",\"label\":\"Allow\"},{\"id\":\"dismiss\",\"label\":\"Dismiss\"}]}]",
    });
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(fake.asBackend());

    try dialog.handleKey(.tab, .host_user_key, fake.asBackend());
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, fake.asBackend());
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, fake.asBackend());
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expectEqualStrings("\u{2713} Removed rule", dialog.success().?);

    // Approvals tab accepts Enter (and y) to approve selected request.
    try dialog.handleKey(.tab, .host_user_key, fake.asBackend());
    try std.testing.expectEqual(Section.approvals, dialog.section);
    try dialog.handleKey(.enter, .host_user_key, fake.asBackend());
    try std.testing.expectEqual(@as(usize, 1), fake.approval_responses);
}

test "NET-POL-001.I4 renderer draw passes checkAllAllocationFailures without leaks" {
    // @test(NET-POL-001.I4#a3e5e0fb)
    const Impl = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
            defer screen.deinit(allocator);
            var dialog = try NetworkDialog.init(allocator, "s");
            defer dialog.deinit();
            var renderer = NetworkDialogRenderer.init(allocator);
            defer renderer.deinit();
            try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

const ConflictBackend = struct {
    fake: *sandbox.fake_backend.FakeSbxBackend,
    conflicts_left: usize = 1,
    allow_attempts: usize = 0,
    deny_attempts: usize = 0,
    removed_resource: [128]u8 = @splat(0),
    removed_resource_len: usize = 0,
    removed_was_resource: bool = false,
    late_fake: ?*sandbox.fake_backend.FakeSbxBackend = null,
    use_late: bool = false,
    remove_failure_stderr: ?[]const u8 = null,
    fail_allow_host: ?[]const u8 = null,
    fail_deny_host: ?[]const u8 = null,
    conflict_host: ?[]const u8 = null,
    allow_updates_policy_ls: ?[]const u8 = null,
    allow_updates_policy_log: ?[]const u8 = null,
    allow_hosts: [8][80]u8 = @splat(@splat(0)),
    allow_host_lens: [8]usize = @splat(0),
    allow_host_count: usize = 0,
    deny_hosts: [8][80]u8 = @splat(@splat(0)),
    deny_host_lens: [8]usize = @splat(0),
    deny_host_count: usize = 0,

    fn recordHost(bufs: *[8][80]u8, lens: *[8]usize, count: *usize, host: []const u8) void {
        if (count.* >= bufs.len) return;
        const index = count.*;
        const n = @min(host.len, bufs[index].len);
        @memcpy(bufs[index][0..n], host[0..n]);
        lens[index] = n;
        count.* += 1;
    }

    fn recordedHost(bufs: *const [8][80]u8, lens: *const [8]usize, count: usize, index: usize) []const u8 {
        if (index >= count) return "";
        return bufs[index][0..lens[index]];
    }

    fn asBackend(self: *ConflictBackend) sandbox.backend.SbxBackend {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn listSandboxes(ctx: *anyopaque, allocator: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.SandboxInfo) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().listSandboxes(allocator);
    }
    fn loadNetworkLog(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8) sandbox.backend.Outcome([]sandbox.backend.NetworkLogEntry) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().loadNetworkLog(allocator, sandbox_name);
    }
    fn listPolicies(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8) sandbox.backend.Outcome([]sandbox.backend.PolicyRule) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        if (self.use_late) {
            if (self.late_fake) |late| return late.asBackend().listPolicies(allocator, sandbox_name);
        }
        return self.fake.asBackend().listPolicies(allocator, sandbox_name);
    }
    fn listApprovals(ctx: *anyopaque, allocator: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.ApprovalRequest) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().listApprovals(allocator);
    }
    fn respondApproval(ctx: *anyopaque, allocator: std.mem.Allocator, id: []const u8, option_id: []const u8) sandbox.backend.Outcome(void) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().respondApproval(allocator, id, option_id);
    }
    fn listSecrets(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8) sandbox.backend.Outcome([]sandbox.backend.SecretEntry) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().listSecrets(allocator, sandbox_name);
    }
    fn setSecret(ctx: *anyopaque, allocator: std.mem.Allocator, service: []const u8, options: sandbox.backend.SetSecretOptions, secret: ?*security.secret_buf.DefaultSecretBuffer) sandbox.backend.Outcome(void) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().setSecret(allocator, service, options, secret);
    }
    fn removeSecret(ctx: *anyopaque, allocator: std.mem.Allocator, service: []const u8, sandbox_name: []const u8) sandbox.backend.Outcome(void) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().removeSecret(allocator, service, sandbox_name);
    }
    fn allowNetwork(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8, host: []const u8) sandbox.backend.Outcome(void) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        self.allow_attempts += 1;
        recordHost(&self.allow_hosts, &self.allow_host_lens, &self.allow_host_count, host);
        if (self.fail_allow_host) |target| {
            if (std.mem.eql(u8, host, target)) {
                const stderr = allocator.dupe(u8, "allow denied by daemon\x1b[31m!\x1b[0m \x1b]2;hijack\x07") catch return .{ .err = .{ .kind = .io_failed } };
                return .{ .err = .{ .kind = .non_zero_exit, .stderr = stderr } };
            }
        }
        if (self.conflicts_left > 0 and (self.conflict_host == null or std.mem.eql(u8, host, self.conflict_host.?))) {
            self.conflicts_left -= 1;
            self.use_late = true;
            const stderr = allocator.dupe(u8, "\x1b]2;hijack\x07 conflict: opposite sandbox rule exists") catch return .{ .err = .{ .kind = .io_failed } };
            return .{ .err = .{ .kind = .non_zero_exit, .stderr = stderr } };
        }
        const out = self.fake.asBackend().allowNetwork(allocator, sandbox_name, host);
        switch (out) {
            .ok => {
                if (self.allow_updates_policy_ls) |json| self.fake.fixtures.policy_ls_json = json;
                if (self.allow_updates_policy_log) |json| self.fake.fixtures.policy_log_json = json;
            },
            .err => {},
        }
        return out;
    }
    fn denyNetwork(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8, host: []const u8) sandbox.backend.Outcome(void) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        self.deny_attempts += 1;
        recordHost(&self.deny_hosts, &self.deny_host_lens, &self.deny_host_count, host);
        if (self.fail_deny_host) |target| {
            if (std.mem.eql(u8, host, target)) {
                const stderr = allocator.dupe(u8, "deny denied by daemon\x1b[31m!\x1b[0m \x1b]2;hijack\x07") catch return .{ .err = .{ .kind = .io_failed } };
                return .{ .err = .{ .kind = .non_zero_exit, .stderr = stderr } };
            }
        }
        return self.fake.asBackend().denyNetwork(allocator, sandbox_name, host);
    }
    fn removeNetworkRule(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8, selector: sandbox.backend.RemoveRuleSelector) sandbox.backend.Outcome(void) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        if (self.remove_failure_stderr) |text| {
            const stderr = allocator.dupe(u8, text) catch return .{ .err = .{ .kind = .io_failed } };
            return .{ .err = .{ .kind = .non_zero_exit, .stderr = stderr } };
        }
        switch (selector) {
            .id => |id| {
                self.removed_was_resource = false;
                const n = @min(id.len, self.removed_resource.len);
                @memcpy(self.removed_resource[0..n], id[0..n]);
                self.removed_resource_len = n;
            },
            .resource => |resource| {
                self.removed_was_resource = true;
                const n = @min(resource.len, self.removed_resource.len);
                @memcpy(self.removed_resource[0..n], resource[0..n]);
                self.removed_resource_len = n;
            },
        }
        return self.fake.asBackend().removeNetworkRule(allocator, sandbox_name, selector);
    }
    fn removeEnvironment(ctx: *anyopaque, allocator: std.mem.Allocator, paths: []const []const u8) sandbox.backend.Outcome(void) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().removeEnvironment(allocator, paths);
    }
    fn runEnvironment(ctx: *anyopaque, allocator: std.mem.Allocator, paths: []const []const u8, args: []const []const u8) sandbox.backend.Outcome(void) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().runEnvironment(allocator, paths, args);
    }
    fn execEnvironment(ctx: *anyopaque, allocator: std.mem.Allocator, paths: []const []const u8, command: []const []const u8) sandbox.backend.Outcome(void) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().execEnvironment(allocator, paths, command);
    }
    fn streamEvents(ctx: *anyopaque, allocator: std.mem.Allocator, callback: sandbox.backend.EventCallback) sandbox.backend.Outcome(void) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().streamEvents(allocator, callback);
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

test "NET-POL-001.E2 backend conflict displays sanitized conflict modal then removes resource and retries" {
    // @test(NET-POL-001.E2#7acc63a5)
    // @test(NET-POL-001.I5#5f8c6eb9)
    // @test(NET-POL-001.I7#f2e474de)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{});
    var conflict_backend = ConflictBackend{ .fake = &fake, .conflicts_left = 1 };
    const sx = conflict_backend.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);

    try dialog.handleKey(.{ .char = 'm' }, .host_user_key, sx);
    for ("registry.npmjs.org") |ch| try dialog.handleKey(.{ .char = ch }, .host_user_key, sx);
    try dialog.handleKey(.enter, .host_user_key, sx);
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    try std.testing.expect(conflict_backend.conflicts_left == 0);
    try std.testing.expectEqual(@as(usize, 0), fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);
    try std.testing.expect(dialog.pending_conflict_message != null);
    try std.testing.expect(std.mem.indexOf(u8, dialog.pending_conflict_message.?, "conflict") != null);
    try std.testing.expect(std.mem.indexOfScalar(u8, dialog.pending_conflict_message.?, 0x1b) == null);
    try std.testing.expect(std.mem.indexOf(u8, dialog.pending_conflict_message.?, "hijack") == null);

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    var renderer = NetworkDialogRenderer.init(allocator);
    defer renderer.deinit();
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expectEqual(tui.tokens.danger_color.toVaxis(), screen.readCell(0, 0).?.style.fg);
    var found_conflict = false;
    var row_buf: [2048]u8 = undefined;
    for (0..screen.height) |row_usize| {
        var used: usize = 0;
        for (0..screen.width) |col| {
            const grapheme = screen.readCell(@intCast(col), @intCast(row_usize)).?.char.grapheme;
            try expectCellSafe(grapheme);
            if (used + grapheme.len <= row_buf.len) {
                @memcpy(row_buf[used .. used + grapheme.len], grapheme);
                used += grapheme.len;
            }
        }
        const line = row_buf[0..used];
        if (std.mem.indexOf(u8, line, "Conflict:") != null and std.mem.indexOf(u8, line, "conflict") != null) found_conflict = true;
        try std.testing.expect(std.mem.indexOf(u8, line, "hijack") == null);
    }
    try std.testing.expect(found_conflict);

    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expect(conflict_backend.removed_was_resource);
    try std.testing.expectEqualStrings(
        "registry.npmjs.org",
        conflict_backend.removed_resource[0..conflict_backend.removed_resource_len],
    );
    try std.testing.expectEqual(@as(usize, 1), fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 1), fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 2), conflict_backend.allow_attempts);
    try std.testing.expect(dialog.inlineError() == null);
}

const TestPort = struct {
    fn writeInput(_: ?*anyopaque, _: []const u8) tui.router.PortError!void {}
    fn writePaste(_: ?*anyopaque, _: []const u8) tui.router.PortError!void {}
    fn mouse(_: ?*anyopaque, _: tui.router.PtyMouseEvent) tui.router.PortError!tui.router.MouseResult {
        return .ignored;
    }
    fn scrollShortcut(_: ?*anyopaque, _: tui.router.ScrollKey, _: bool) bool {
        return false;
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

const DummyOscWriter = struct {
    fn write(_: ?*anyopaque, _: []const u8) tui.osc2.WriteError!void {}
};

test "NET-IN-001 SessionDialogs provider opens network dialog, refreshes, confirms conflict and drains live events" {
    // @test(NET-IN-001#94a69b9d)
    // @test(NET-POL-001.I7#f2e474de)
    // @test(NET-POL-001.S3#daa9da5f)
    const allocator = std.testing.allocator;
    const ls_json = try readFixture(allocator, "testdata/sbx/json/policy_ls.json");
    defer allocator.free(ls_json);
    const log_json = try readFixture(allocator, "testdata/sbx/json/policy_log.json");
    defer allocator.free(log_json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = ls_json,
        .policy_log_json = log_json,
        .approvals_json = "[]",
        .events_json = "",
    });
    const sx = fake.asBackend();
    const worker = try sandbox.events.EventWorker.start(allocator, sx, .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 10,
        .max_backoff_ms = 20,
        .terminate_timeout_ms = 100,
    });
    defer worker.deinit();
    for (0..300) |_| {
        const summary = worker.summary();
        if (summary.initialized and summary.resync_generation > 0) break;
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(10), .awake) catch {};
    }
    fake.policy_list_calls = 0;
    fake.network_log_loads = 0;
    fake.approval_list_calls = 0;

    var router = try tui.router.Router.init(allocator, .{
        .terminal = .{ .ctx = null, .vtable = &TestPort.vtable },
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();
    var bar = tui.status_bar.StatusBarState{};
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{
        .agent = "agent",
        .sandbox = "claude-demo",
        .writer = .{ .ctx = null, .writeFn = DummyOscWriter.write },
    });
    defer osc.deinit();
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = sx,
        .worker = worker,
        .sandbox_name = "claude-demo",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
    };

    var controller = SessionDialogs.init();
    defer controller.deinit();
    const provider = controller.provider();
    const open_fn = provider.vtable.open.?;
    const key_fn = provider.vtable.key.?;
    const event_fn = provider.vtable.event.?;
    const draw_fn = provider.vtable.draw.?;
    const layer_fn = provider.vtable.layer.?;
    const escape_fn = provider.vtable.escapeSublayer.?;

    open_fn(provider.ctx, &host, .network);
    try std.testing.expectEqual(@as(usize, 1), fake.policy_list_calls);
    try std.testing.expectEqual(@as(usize, 1), fake.network_log_loads);
    try std.testing.expectEqual(@as(usize, 1), fake.approval_list_calls);
    try std.testing.expectEqual(tui.focus.DialogLayer.root, layer_fn(provider.ctx, .network));

    key_fn(provider.ctx, &host, .network, .{ .codepoint = 'm' });
    try std.testing.expectEqual(tui.focus.DialogLayer.sub_form, layer_fn(provider.ctx, .network));
    for ("api.example.com") |ch| key_fn(provider.ctx, &host, .network, .{ .codepoint = ch });
    key_fn(provider.ctx, &host, .network, .{ .codepoint = vaxis.Key.enter });
    try std.testing.expectEqual(tui.focus.DialogLayer.confirm, layer_fn(provider.ctx, .network));
    try std.testing.expectEqual(@as(usize, 0), fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);
    key_fn(provider.ctx, &host, .network, .{ .codepoint = 'y' });
    try std.testing.expectEqual(tui.focus.DialogLayer.root, layer_fn(provider.ctx, .network));
    try std.testing.expectEqual(@as(usize, 1), fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 1), fake.allow_calls);

    // Live drained event feeds the persistent NotificationFeed.
    var ev = sandbox.backend.Event{
        .event_type = @constCast("policy.network"),
        .sandbox_name = @constCast("claude-demo"),
        .action = @constCast("blocked"),
        .host = @constCast("blocked-live.example.com:443"),
        .message = @constCast("No matching allow rule"),
        .seq = 9,
    };
    event_fn(provider.ctx, &host, &ev);
    try std.testing.expect(controller.notifs != null);
    try std.testing.expectEqual(@as(usize, 1), controller.notifs.?.feed.len);
    try std.testing.expectEqualStrings(
        "blocked-live.example.com:443",
        controller.notifs.?.feed.entryAt(0).?.text(),
    );
    try std.testing.expectEqual(@as(u64, 1), controller.notifs.?.feed.entryAt(0).?.count);

    // Draw returns true and renders the active dialog.
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try std.testing.expect(draw_fn(provider.ctx, &host, rootWindow(&screen), .network));

    // Escape sublayer cancels any nested state cleanly.
    key_fn(provider.ctx, &host, .network, .{ .codepoint = 'm' });
    try std.testing.expectEqual(tui.focus.DialogLayer.sub_form, layer_fn(provider.ctx, .network));
    escape_fn(provider.ctx, &host, .network);
    try std.testing.expectEqual(tui.focus.DialogLayer.root, layer_fn(provider.ctx, .network));
}

test "NET-IN-001 SessionDialogs approvals quick-allow routes through policy conflict confirm" {
    // @test(NET-IN-001#94a69b9d)
    // @test(NET-POL-001.E2#7acc63a5)
    // @test(NET-POL-001.I5#5f8c6eb9)
    const allocator = std.testing.allocator;
    const ls_json = try readFixture(allocator, "testdata/sbx/json/policy_ls.json");
    defer allocator.free(ls_json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = ls_json,
        .approvals_json = "[]",
        .events_json = "",
    });
    const sx = fake.asBackend();
    const worker = try sandbox.events.EventWorker.start(allocator, sx, .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 10,
        .max_backoff_ms = 20,
        .terminate_timeout_ms = 100,
    });
    defer worker.deinit();
    var router = try tui.router.Router.init(allocator, .{
        .terminal = .{ .ctx = null, .vtable = &TestPort.vtable },
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();
    var bar = tui.status_bar.StatusBarState{};
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{
        .agent = "agent",
        .sandbox = "claude-demo",
        .writer = .{ .ctx = null, .writeFn = DummyOscWriter.write },
    });
    defer osc.deinit();
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = sx,
        .worker = worker,
        .sandbox_name = "claude-demo",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
    };
    var controller = SessionDialogs.init();
    defer controller.deinit();
    const provider = controller.provider();
    const open_fn = provider.vtable.open.?;
    const key_fn = provider.vtable.key.?;
    const event_fn = provider.vtable.event.?;
    const layer_fn = provider.vtable.layer.?;
    const escape_fn = provider.vtable.escapeSublayer.?;

    var ev = sandbox.backend.Event{
        .event_type = @constCast("policy.network"),
        .sandbox_name = @constCast("claude-demo"),
        .action = @constCast("blocked"),
        .host = @constCast("api.example.com:443"),
        .message = @constCast("No matching allow rule"),
        .seq = 1,
    };
    event_fn(provider.ctx, &host, &ev);
    open_fn(provider.ctx, &host, .approvals);
    try std.testing.expect(controller.notifs != null);
    try std.testing.expectEqual(@as(usize, 1), controller.notifs.?.feed.len);
    key_fn(provider.ctx, &host, .approvals, .{ .codepoint = vaxis.Key.tab });
    key_fn(provider.ctx, &host, .approvals, .{ .codepoint = 'a' });
    try std.testing.expectEqual(tui.focus.DialogLayer.confirm, layer_fn(provider.ctx, .approvals));
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 0), fake.allow_calls);
    key_fn(provider.ctx, &host, .approvals, .{ .codepoint = 'n' });
    try std.testing.expectEqual(tui.focus.DialogLayer.root, layer_fn(provider.ctx, .approvals));
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);
    key_fn(provider.ctx, &host, .approvals, .{ .codepoint = 'a' });
    try std.testing.expectEqual(tui.focus.DialogLayer.confirm, layer_fn(provider.ctx, .approvals));
    key_fn(provider.ctx, &host, .approvals, .{ .codepoint = 'y' });
    try std.testing.expectEqual(tui.focus.DialogLayer.root, layer_fn(provider.ctx, .approvals));
    try std.testing.expectEqual(@as(usize, 1), fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 1), fake.allow_calls);
    escape_fn(provider.ctx, &host, .approvals);
}

test "NET-POL-001.E2 quick confirm draw preserves cells after draw_fn returns and is OOM safe" {
    // @test(NET-POL-001.E2#7acc63a5)
    // @test(NET-POL-001.I5#5f8c6eb9)
    // @test(NET-POL-001.I4#a3e5e0fb)
    const allocator = std.testing.allocator;
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = undefined,
        .worker = undefined,
        .sandbox_name = "claude-demo",
        .status_bar = undefined,
        .osc2 = undefined,
        .menu_model = undefined,
        .router = undefined,
    };
    var controller = SessionDialogs.init();
    defer controller.deinit();
    controller.allocator = allocator;
    controller.pending_quick_host = try allocator.dupe(u8, "api.example.com");
    var res = [3][]u8{ @constCast("api.example.com"), @constCast("cdn.example.com"), @constCast("static.example.com") };
    var rule = sandbox.backend.PolicyRule{
        .id = @constCast("rule-42 \x1b]2;hijack\x07"),
        .scope = @constCast("sandbox:claude-demo"),
        .applies_to = @constCast("sandbox:claude-demo"),
        .resource_type = @constCast("network"),
        .decision = @constCast("deny"),
        .status = @constCast("active"),
        .editable = true,
        .resources = res[0..],
    };
    try controller.quick_opposite.append(allocator, &rule);
    controller.quick_fallback_resource = false;

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    const provider = controller.provider();
    const draw_fn = provider.vtable.draw.?;
    try std.testing.expect(draw_fn(provider.ctx, &host, rootWindow(&screen), .approvals));
    try std.testing.expect(controller.quick_arena != null);

    // Cells remain valid AFTER draw_fn returns (arena is persistent, not stack-local).
    try std.testing.expectEqual(tui.tokens.danger_color.toVaxis(), screen.readCell(0, 0).?.style.fg);
    var found_summary = false;
    var found_resource = false;
    var row_buf: [2048]u8 = undefined;
    for (0..screen.height) |row_usize| {
        var used: usize = 0;
        for (0..screen.width) |col| {
            const cell = screen.readCell(@intCast(col), @intCast(row_usize)).?;
            const grapheme = cell.char.grapheme;
            try expectCellSafe(grapheme);
            if (used + grapheme.len <= row_buf.len) {
                @memcpy(row_buf[used .. used + grapheme.len], grapheme);
                used += grapheme.len;
            }
        }
        const line = row_buf[0..used];
        if (std.mem.indexOf(u8, line, "Remove 1 opposite sandbox rule(s) and allow api.example.com?") != null) found_summary = true;
        if (std.mem.indexOf(u8, line, "api.example.com (+2 more)") != null) found_resource = true;
        try std.testing.expect(std.mem.indexOf(u8, line, "hijack") == null);
    }
    try std.testing.expect(found_summary);
    try std.testing.expect(found_resource);

    const Impl = struct {
        fn run(a: std.mem.Allocator) !void {
            var impl_screen = try vaxis.Screen.init(a, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
            defer impl_screen.deinit(a);
            var impl_host = tui.session.DialogHost{
                .allocator = a,
                .backend = undefined,
                .worker = undefined,
                .sandbox_name = "claude-demo",
                .status_bar = undefined,
                .osc2 = undefined,
                .menu_model = undefined,
                .router = undefined,
            };
            var impl_controller = SessionDialogs.init();
            impl_controller.allocator = a;
            defer impl_controller.deinit();
            impl_controller.pending_quick_host = try a.dupe(u8, "api.example.com");
            var impl_res = [2][]u8{ @constCast("api.example.com"), @constCast("cdn.example.com") };
            var impl_rule = sandbox.backend.PolicyRule{
                .id = @constCast("rule-42"),
                .scope = @constCast("sandbox:claude-demo"),
                .applies_to = @constCast("sandbox:claude-demo"),
                .resource_type = @constCast("network"),
                .decision = @constCast("deny"),
                .status = @constCast("active"),
                .editable = true,
                .resources = impl_res[0..],
            };
            try impl_controller.quick_opposite.append(a, &impl_rule);
            try impl_controller.drawQuickConfirm(&impl_host, rootWindow(&impl_screen));
            for (0..impl_screen.height) |row_usize| {
                for (0..impl_screen.width) |col| {
                    try expectCellSafe(impl_screen.readCell(@intCast(col), @intCast(row_usize)).?.char.grapheme);
                }
            }
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

test "NET-IN-001 shifted host keys route through Router feedHostBytes to OverlayState and SessionDialogs" {
    // @test(NET-IN-001#94a69b9d)
    // @test(NET-APR-002.I4#359899c1)
    // @test(NET-NTF-001.I5#fb24092c)
    // @test(NET-POL-001.I3#6b8b9d92)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = "{\"rules\":[]}",
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
        .approvals_json = "[]",
        .events_json = "",
    });
    const sx = fake.asBackend();
    const worker = try sandbox.events.EventWorker.start(allocator, sx, .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 10,
        .max_backoff_ms = 20,
        .terminate_timeout_ms = 100,
    });
    defer worker.deinit();
    var waited: usize = 0;
    while (waited < 3000 and !(worker.summary().initialized and worker.summary().resync_generation > 0)) : (waited += 5) {
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }

    var bar = tui.status_bar.StatusBarState{};
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{
        .agent = "agent",
        .sandbox = "claude-demo",
        .writer = .{ .ctx = null, .writeFn = DummyOscWriter.write },
    });
    defer osc.deinit();
    var controller = SessionDialogs.init();
    defer controller.deinit();
    var provider = controller.provider();
    var router = try tui.router.Router.init(allocator, .{
        .terminal = .{ .ctx = null, .vtable = &TestPort.vtable },
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = sx,
        .worker = worker,
        .sandbox_name = "claude-demo",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
    };
    var overlay_state = tui.session.OverlayState{
        .worker = worker,
        .osc2_ctl = &osc,
        .provider = &provider,
        .dialog_host = &host,
    };
    router.overlay = overlay_state.sink();

    try router.openDialogForHost(.approvals);
    try std.testing.expect(controller.notifs != null);
    const event_fn = provider.vtable.event.?;
    var ev1 = sandbox.backend.Event{
        .event_type = @constCast("policy.network"),
        .sandbox_name = @constCast("claude-demo"),
        .action = @constCast("blocked"),
        .host = @constCast("one.example.com:443"),
        .seq = 1,
    };
    var ev2 = ev1;
    ev2.host = @constCast("two.example.com:443");
    ev2.seq = 2;
    event_fn(provider.ctx, &host, &ev1);
    event_fn(provider.ctx, &host, &ev2);
    try std.testing.expectEqual(@as(usize, 2), controller.notifs.?.feed.len);

    _ = try router.feedHostBytes("\x09"); // Tab switches to feed
    try std.testing.expectEqual(notifs_dialog.Section.feed, controller.notifs.?.section);
    _ = try router.feedHostBytes("d");
    try std.testing.expectEqual(@as(usize, 1), controller.notifs.?.feed.len);

    var ev3 = ev1;
    ev3.host = @constCast("three.example.com:443");
    ev3.seq = 3;
    event_fn(provider.ctx, &host, &ev3);
    var ev4 = ev1;
    ev4.host = @constCast("four.example.com:443");
    ev4.seq = 4;
    event_fn(provider.ctx, &host, &ev4);
    try std.testing.expectEqual(@as(usize, 3), controller.notifs.?.feed.len);
    // Kitty Shift+D: codepoint 'd', shifted 'D', text "D" -> clear ALL.
    _ = try router.feedHostBytes("\x1b[100:68;2;68u");
    try std.testing.expectEqual(@as(usize, 0), controller.notifs.?.feed.len);

    // Close approvals and open Network; shifted '*' and ':' enter manual mode intact.
    _ = try router.feedHostBytes("\x1b");
    try router.openDialogForHost(.network);
    try std.testing.expect(controller.network != null);
    _ = try router.feedHostBytes("m");
    try std.testing.expectEqual(Layer.sub_form, controller.network.?.layer);
    _ = try router.feedHostBytes("\x1b[56:42;2;42u"); // Shift+8 -> '*'
    _ = try router.feedHostBytes(".");
    _ = try router.feedHostBytes("example");
    _ = try router.feedHostBytes(".");
    _ = try router.feedHostBytes("com");
    _ = try router.feedHostBytes("\x1b[59:58;2;58u"); // Shift+; -> ':'
    _ = try router.feedHostBytes("443");
    const manual = controller.network.?;
    try std.testing.expectEqualStrings("*.example.com:443", manual.manual_buf[0..manual.manual_len]);
}

test "NET-POL-001.E2 backend conflict refreshes policy ls and removes a newly-present rule by id" {
    // @test(NET-POL-001.E2#7acc63a5)
    // @test(NET-POL-001.I5#5f8c6eb9)
    // @test(NET-POL-001.I7#f2e474de)
    const allocator = std.testing.allocator;
    const late_ls =
        "{\"rules\":[{\"id\":\"rule-late\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"deny\",\"resources\":[\"registry.npmjs.org\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}]}";
    var early_fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = "{\"rules\":[]}",
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
        .approvals_json = "[]",
        .events_json = "",
    });
    var late_fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = late_ls,
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
        .approvals_json = "[]",
        .events_json = "",
    });
    var conflict_backend = ConflictBackend{ .fake = &early_fake, .conflicts_left = 1, .late_fake = &late_fake };
    const sx = conflict_backend.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);

    try dialog.handleKey(.{ .char = 'm' }, .host_user_key, sx);
    for ("registry.npmjs.org") |ch| try dialog.handleKey(.{ .char = ch }, .host_user_key, sx);
    try dialog.handleKey(.enter, .host_user_key, sx);
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    try std.testing.expect(!dialog.pending_fallback_resource);
    try std.testing.expectEqual(@as(usize, 1), dialog.pending_opposite.items.len);
    try std.testing.expectEqualStrings("rule-late", dialog.pending_opposite.items[0].id.?);
    try std.testing.expectEqual(@as(usize, 0), early_fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 0), late_fake.rule_removals);

    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expect(!conflict_backend.removed_was_resource);
    try std.testing.expectEqualStrings(
        "rule-late",
        conflict_backend.removed_resource[0..conflict_backend.removed_resource_len],
    );
    try std.testing.expectEqual(@as(usize, 1), early_fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 1), early_fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 2), conflict_backend.allow_attempts);
    try std.testing.expect(dialog.inlineError() == null);
}

test "NET-POL-001.E2 confirm backend failure shows sanitized backend error not invalid input" {
    // @test(NET-POL-001.E2#7acc63a5)
    // @test(NET-POL-001.I5#5f8c6eb9)
    const allocator = std.testing.allocator;
    const ls_json = try readFixture(allocator, "testdata/sbx/json/policy_ls.json");
    defer allocator.free(ls_json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = ls_json,
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
        .approvals_json = "[]",
    });
    var conflict_backend = ConflictBackend{
        .fake = &fake,
        .conflicts_left = 0,
        .remove_failure_stderr = "remove denied by daemon\x1b[31m!\x1b[0m \x1b]2;hijack\x07",
    };
    const sx = conflict_backend.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try dialog.handleKey(.{ .char = 'm' }, .host_user_key, sx);
    for ("api.example.com") |ch| try dialog.handleKey(.{ .char = ch }, .host_user_key, sx);
    try dialog.handleKey(.enter, .host_user_key, sx);
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 0), fake.allow_calls);
    const err_text = dialog.inlineError() orelse return error.TestUnexpectedResult;
    try std.testing.expect(!std.mem.eql(u8, err_text, "invalid input"));
    try std.testing.expect(std.mem.indexOf(u8, err_text, "remove denied by daemon") != null);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "hijack") == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, err_text, 0x1b) == null);
}

test "NET-POL-001.I5 I7 refreshFromBackend while confirm pending clears dangling rule pointers" {
    // @test(NET-POL-001.I5#5f8c6eb9)
    // @test(NET-POL-001.I7#f2e474de)
    // @test(NET-POL-001.I8#e9c74b12)
    const allocator = std.testing.allocator;
    const ls_json = try readFixture(allocator, "testdata/sbx/json/policy_ls.json");
    defer allocator.free(ls_json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = ls_json,
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
        .approvals_json = "[]",
    });
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);

    // Conflict confirm with pending_opposite pointing into self.rules.
    try dialog.handleKey(.{ .char = 'm' }, .host_user_key, sx);
    for ("api.example.com") |ch| try dialog.handleKey(.{ .char = ch }, .host_user_key, sx);
    try dialog.handleKey(.enter, .host_user_key, sx);
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    try std.testing.expect(dialog.pending_rule == null);
    try std.testing.expect(dialog.pending_opposite.items.len > 0);

    try dialog.refreshFromBackend(sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expect(dialog.pending_kind == null);
    try std.testing.expect(dialog.pending_host == null);
    try std.testing.expect(dialog.pending_rule == null);
    try std.testing.expectEqual(@as(usize, 0), dialog.pending_opposite.items.len);

    // Remove-rule confirm with pending_rule pointing into self.rules.
    dialog.section = .rules;
    dialog.selected_rule = 0;
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    try std.testing.expect(dialog.pending_rule != null);
    try dialog.refreshFromBackend(sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expect(dialog.pending_kind == null);
    try std.testing.expect(dialog.pending_rule == null);
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);
}

test "NET-POL-001.I4 renderer skips non-network shadow and displays multi-resource summaries" {
    // @test(NET-POL-001.I4#a3e5e0fb)
    const allocator = std.testing.allocator;
    const ls_json =
        "{\"rules\":[" ++
        "{\"id\":\"global-deny\",\"scope\":\"global\",\"resource_type\":\"network\",\"decision\":\"deny\",\"resources\":[\"**\"],\"editable\":false,\"status\":\"active\"}," ++
        "{\"id\":\"fs-allow\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"filesystem:read\",\"decision\":\"allow\",\"resources\":[\"**\"],\"editable\":false,\"status\":\"active\"}," ++
        "{\"id\":\"net-allow\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"api.example.com\",\"cdn.example.com\",\"static.example.com\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}]}";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = ls_json,
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
        .approvals_json = "[]",
    });
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(fake.asBackend());
    dialog.section = .rules;

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    var renderer = NetworkDialogRenderer.init(allocator);
    defer renderer.deinit();
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    var found_multi = false;
    var found_fs = false;
    var saw_fs_shadow = false;
    var row_buf: [2048]u8 = undefined;
    for (0..screen.height) |row_usize| {
        var used: usize = 0;
        for (0..screen.width) |col| {
            const grapheme = screen.readCell(@intCast(col), @intCast(row_usize)).?.char.grapheme;
            try expectCellSafe(grapheme);
            if (used + grapheme.len <= row_buf.len) {
                @memcpy(row_buf[used .. used + grapheme.len], grapheme);
                used += grapheme.len;
            }
        }
        const line = row_buf[0..used];
        if (std.mem.indexOf(u8, line, "api.example.com (+2 more)") != null) found_multi = true;
        if (std.mem.indexOf(u8, line, "filesystem:read") != null) {
            found_fs = true;
            if (std.mem.indexOf(u8, line, "shadowed") != null) saw_fs_shadow = true;
        }
    }
    try std.testing.expect(found_multi);
    try std.testing.expect(found_fs);
    try std.testing.expect(!saw_fs_shadow);

    dialog.selected_rule = 2;
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, fake.asBackend());
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    var screen2 = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen2.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen2), &dialog);
    var found_confirm_multi = false;
    for (0..screen2.height) |row_usize| {
        var used: usize = 0;
        for (0..screen2.width) |col| {
            const grapheme = screen2.readCell(@intCast(col), @intCast(row_usize)).?.char.grapheme;
            try expectCellSafe(grapheme);
            if (used + grapheme.len <= row_buf.len) {
                @memcpy(row_buf[used .. used + grapheme.len], grapheme);
                used += grapheme.len;
            }
        }
        const line = row_buf[0..used];
        if (std.mem.indexOf(u8, line, "api.example.com (+2 more)") != null) found_confirm_multi = true;
    }
    try std.testing.expect(found_confirm_multi);
}

const ApprovalRespondBackend = struct {
    fake: *sandbox.fake_backend.FakeSbxBackend,
    responded: bool = false,

    fn asBackend(self: *ApprovalRespondBackend) sandbox.backend.SbxBackend {
        return .{ .ctx = self, .vtable = &vtable };
    }
    fn listSandboxes(ctx: *anyopaque, allocator: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.SandboxInfo) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().listSandboxes(allocator);
    }
    fn loadNetworkLog(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8) sandbox.backend.Outcome([]sandbox.backend.NetworkLogEntry) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().loadNetworkLog(allocator, sandbox_name);
    }
    fn listPolicies(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8) sandbox.backend.Outcome([]sandbox.backend.PolicyRule) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().listPolicies(allocator, sandbox_name);
    }
    fn listApprovals(ctx: *anyopaque, allocator: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.ApprovalRequest) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        if (self.responded) return .{ .ok = &.{} };
        return self.fake.asBackend().listApprovals(allocator);
    }
    fn respondApproval(ctx: *anyopaque, allocator: std.mem.Allocator, id: []const u8, option_id: []const u8) sandbox.backend.Outcome(void) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        const out = self.fake.asBackend().respondApproval(allocator, id, option_id);
        switch (out) {
            .ok => self.responded = true,
            .err => {},
        }
        return out;
    }
    fn listSecrets(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8) sandbox.backend.Outcome([]sandbox.backend.SecretEntry) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().listSecrets(allocator, sandbox_name);
    }
    fn setSecret(ctx: *anyopaque, allocator: std.mem.Allocator, service: []const u8, options: sandbox.backend.SetSecretOptions, secret: ?*security.secret_buf.DefaultSecretBuffer) sandbox.backend.Outcome(void) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().setSecret(allocator, service, options, secret);
    }
    fn removeSecret(ctx: *anyopaque, allocator: std.mem.Allocator, service: []const u8, sandbox_name: []const u8) sandbox.backend.Outcome(void) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().removeSecret(allocator, service, sandbox_name);
    }
    fn allowNetwork(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8, host: []const u8) sandbox.backend.Outcome(void) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().allowNetwork(allocator, sandbox_name, host);
    }
    fn denyNetwork(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8, host: []const u8) sandbox.backend.Outcome(void) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().denyNetwork(allocator, sandbox_name, host);
    }
    fn removeNetworkRule(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8, selector: sandbox.backend.RemoveRuleSelector) sandbox.backend.Outcome(void) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().removeNetworkRule(allocator, sandbox_name, selector);
    }
    fn removeEnvironment(ctx: *anyopaque, allocator: std.mem.Allocator, paths: []const []const u8) sandbox.backend.Outcome(void) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().removeEnvironment(allocator, paths);
    }
    fn runEnvironment(ctx: *anyopaque, allocator: std.mem.Allocator, paths: []const []const u8, args: []const []const u8) sandbox.backend.Outcome(void) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().runEnvironment(allocator, paths, args);
    }
    fn execEnvironment(ctx: *anyopaque, allocator: std.mem.Allocator, paths: []const []const u8, command: []const []const u8) sandbox.backend.Outcome(void) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().execEnvironment(allocator, paths, command);
    }
    fn streamEvents(ctx: *anyopaque, allocator: std.mem.Allocator, callback: sandbox.backend.EventCallback) sandbox.backend.Outcome(void) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().streamEvents(allocator, callback);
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

test "NET-APR-001.I5 NET-POL-001.I7 live approval responses request resync and keep counters decremented" {
    // @test(NET-APR-001.I5#48c99ef5)
    // @test(NET-POL-001.I7#f2e474de)
    // @test(NET-IN-001#94a69b9d)
    const allocator = std.testing.allocator;
    const apr_json = try readFixture(allocator, "testdata/sbx/json/real_v054_approval_ls.json");
    defer allocator.free(apr_json);
    const log_json = try readFixture(allocator, "testdata/sbx/json/policy_log.json");
    defer allocator.free(log_json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = "{\"rules\":[]}",
        .policy_log_json = log_json,
        .approvals_json = apr_json,
        .events_json = "",
    });
    var approval_backend = ApprovalRespondBackend{ .fake = &fake };
    const sx = approval_backend.asBackend();
    const worker = try sandbox.events.EventWorker.start(allocator, sx, .{
        .sandbox_name = "claude-capsilo",
        .io = std.testing.io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 10,
        .max_backoff_ms = 20,
        .terminate_timeout_ms = 100,
    });
    defer worker.deinit();
    var waited: usize = 0;
    while (waited < 3000) : (waited += 5) {
        const s = worker.summary();
        if (s.initialized and s.resync_generation > 0 and s.open_approvals == 2) break;
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }
    try std.testing.expectEqual(@as(usize, 2), worker.summary().open_approvals);

    var router = try tui.router.Router.init(allocator, .{
        .terminal = .{ .ctx = null, .vtable = &TestPort.vtable },
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();
    var bar = tui.status_bar.StatusBarState{};
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{
        .agent = "agent",
        .sandbox = "claude-capsilo",
        .writer = .{ .ctx = null, .writeFn = DummyOscWriter.write },
    });
    defer osc.deinit();
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = sx,
        .worker = worker,
        .sandbox_name = "claude-capsilo",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
    };
    var controller = SessionDialogs.init();
    defer controller.deinit();
    const provider = controller.provider();
    provider.vtable.open.?(provider.ctx, &host, .approvals);
    try std.testing.expectEqual(@as(usize, 2), controller.notifs.?.approvals.count());
    try std.testing.expectEqual(@as(u32, 2), bar.open_approvals);

    provider.vtable.key.?(provider.ctx, &host, .approvals, .{ .codepoint = 'y' });
    try std.testing.expectEqual(@as(usize, 1), controller.notifs.?.approvals.count());
    var stale = sandbox.resync.Summary{
        .open_approvals = 2,
        .unread_count = 0,
        .resync_generation = host.approval_override_generation,
        .approval_epoch = host.approval_override_epoch,
    };
    for (0..3) |_| {
        host.applyLiveCounters(stale);
        try std.testing.expectEqual(@as(u32, 1), bar.open_approvals);
        try std.testing.expectEqual(@as(u64, 1), osc.open_approvals);
        try std.testing.expectEqual(@as(u32, 1), router.menu_model.counts.open_approvals);
    }

    provider.vtable.key.?(provider.ctx, &host, .approvals, .{ .codepoint = 'x' });
    try std.testing.expectEqual(@as(usize, 0), controller.notifs.?.approvals.count());
    stale.open_approvals = 1;
    stale.resync_generation = host.approval_override_generation;
    stale.approval_epoch = host.approval_override_epoch;
    for (0..3) |_| {
        host.applyLiveCounters(stale);
        try std.testing.expectEqual(@as(u32, 0), bar.open_approvals);
        try std.testing.expectEqual(@as(u64, 0), osc.open_approvals);
        try std.testing.expectEqual(@as(u32, 0), router.menu_model.counts.open_approvals);
    }
    waited = 0;
    while (waited < 3000) : (waited += 5) {
        host.applyLiveCounters(worker.summary());
        if (worker.summary().open_approvals == 0 and bar.open_approvals == 0) break;
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }
    try std.testing.expectEqual(@as(usize, 0), worker.summary().open_approvals);
    try std.testing.expectEqual(@as(u32, 0), bar.open_approvals);
    try std.testing.expectEqual(@as(u64, 0), osc.open_approvals);
}

test "NET-APR-001.I5 NetworkDialog refresh and live blocked events keep blocked_hosts badge updated" {
    // @test(NET-APR-001.I5#48c99ef5)
    // @test(NET-POL-001.I7#f2e474de)
    // @test(NET-IN-001#94a69b9d)
    const allocator = std.testing.allocator;
    const log_json = try readFixture(allocator, "testdata/sbx/json/policy_log.json");
    defer allocator.free(log_json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = "{\"rules\":[]}",
        .policy_log_json = log_json,
        .approvals_json = "[]",
        .events_json = "",
    });
    const sx = fake.asBackend();
    const worker = try sandbox.events.EventWorker.start(allocator, sx, .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 10,
        .max_backoff_ms = 20,
        .terminate_timeout_ms = 100,
    });
    defer worker.deinit();
    var router = try tui.router.Router.init(allocator, .{
        .terminal = .{ .ctx = null, .vtable = &TestPort.vtable },
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();
    var bar = tui.status_bar.StatusBarState{};
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{
        .agent = "agent",
        .sandbox = "claude-demo",
        .writer = .{ .ctx = null, .writeFn = DummyOscWriter.write },
    });
    defer osc.deinit();
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = sx,
        .worker = worker,
        .sandbox_name = "claude-demo",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
    };
    var controller = SessionDialogs.init();
    defer controller.deinit();
    const provider = controller.provider();
    provider.vtable.open.?(provider.ctx, &host, .network);
    try std.testing.expectEqual(@as(u32, 2), router.menu_model.counts.blocked_hosts);

    var live = sandbox.backend.Event{
        .event_type = @constCast("policy.network"),
        .sandbox_name = @constCast("claude-demo"),
        .action = @constCast("blocked"),
        .host = @constCast("fresh-blocked.example.com:443"),
        .seq = 7,
    };
    provider.vtable.event.?(provider.ctx, &host, &live);
    try std.testing.expectEqual(@as(u32, 3), router.menu_model.counts.blocked_hosts);
    // Repeating the same blocked host increments dedup count but not distinct blocked_hosts.
    provider.vtable.event.?(provider.ctx, &host, &live);
    try std.testing.expectEqual(@as(u32, 3), router.menu_model.counts.blocked_hosts);
}

const three_blocked_log_json =
    "{\"updated_at\":null,\"allowed\":[],\"blocked\":[" ++
    "{\"host\":\"alpha.example.com\",\"count\":1,\"reason\":\"denied\"}," ++
    "{\"host\":\"beta.example.com\",\"count\":1,\"reason\":\"denied\"}," ++
    "{\"host\":\"gamma.example.com\",\"count\":1,\"reason\":\"denied\"}]}";

test "NET-POL-001.S4 batch allows checked connections individually and refreshes policy once" {
    // @test(NET-POL-001.S4#da66f60f)
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-POL-001.I1#3f7471d6)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = three_blocked_log_json,
        .policy_ls_json = "{\"rules\":[]}",
        .approvals_json = "[]",
    });
    var policy_backend = ConflictBackend{ .fake = &fake, .conflicts_left = 0 };
    const sx = policy_backend.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try std.testing.expectEqual(@as(usize, 3), dialog.connectionCount());

    try dialog.handleKey(.space, .host_user_key, sx);
    try std.testing.expect(dialog.isHostChecked("alpha.example.com"));
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, sx);
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, sx);
    try dialog.handleKey(.space, .host_user_key, sx);
    try std.testing.expect(dialog.isHostChecked("gamma.example.com"));
    try std.testing.expectEqual(@as(usize, 2), dialog.checkedHostCount());

    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 2), fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 0), fake.deny_calls);
    try std.testing.expectEqual(@as(usize, 2), policy_backend.allow_attempts);
    try std.testing.expectEqualStrings("alpha.example.com", ConflictBackend.recordedHost(&policy_backend.allow_hosts, &policy_backend.allow_host_lens, policy_backend.allow_host_count, 0));
    try std.testing.expectEqualStrings("gamma.example.com", ConflictBackend.recordedHost(&policy_backend.allow_hosts, &policy_backend.allow_host_lens, policy_backend.allow_host_count, 1));
    try std.testing.expectEqualStrings("claude-demo", fake.lastSandbox());
    try std.testing.expectEqual(@as(usize, 2), fake.policy_list_calls);
    try std.testing.expectEqual(@as(usize, 2), fake.network_log_loads);
    try std.testing.expectEqual(@as(usize, 2), fake.approval_list_calls);
    try std.testing.expectEqual(@as(usize, 0), dialog.checkedHostCount());
    try std.testing.expectEqualStrings("\u{2713} Allowed 2/2", dialog.success().?);
}

test "NET-POL-001.I8 Shift+A and batch actions scope to visible filtered connections and prune stale marks" {
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-POL-001.I1#3f7471d6)
    // @test(NET-POL-001.I2#25cfe3cc)
    const allocator = std.testing.allocator;
    const log_json =
        "{\"updated_at\":null,\"allowed\":[{\"host\":\"api.example.com\",\"count\":2}]," ++
        "\"blocked\":[{\"host\":\"registry.npmjs.org\",\"count\":1},{\"host\":\"ads.example.com\",\"count\":1}]}";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_json,
        .policy_ls_json = "{\"rules\":[]}",
        .approvals_json = "[]",
    });
    var policy_backend = ConflictBackend{ .fake = &fake, .conflicts_left = 0 };
    const sx = policy_backend.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);

    try dialog.handleKey(.{ .char = 'f' }, .host_user_key, sx);
    try std.testing.expectEqual(ConnectionFilter.blocked, dialog.filter);
    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 2), dialog.checkedHostCount());
    try std.testing.expect(dialog.isHostChecked("registry.npmjs.org"));
    try std.testing.expect(dialog.isHostChecked("ads.example.com"));
    try std.testing.expect(!dialog.isHostChecked("api.example.com"));
    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 0), dialog.checkedHostCount());
    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 2), dialog.checkedHostCount());

    // Marks remain keyed by host across filters; actions only touch visible checked rows.
    try dialog.handleKey(.{ .char = 'f' }, .host_user_key, sx);
    try std.testing.expectEqual(ConnectionFilter.allowed, dialog.filter);
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 0), fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 2), dialog.checkedHostCount());

    try dialog.handleKey(.{ .char = 'f' }, .host_user_key, sx);
    try std.testing.expectEqual(ConnectionFilter.all, dialog.filter);
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 2), fake.allow_calls);
    try std.testing.expectEqualStrings("registry.npmjs.org", ConflictBackend.recordedHost(&policy_backend.allow_hosts, &policy_backend.allow_host_lens, policy_backend.allow_host_count, 0));
    try std.testing.expectEqualStrings("ads.example.com", ConflictBackend.recordedHost(&policy_backend.allow_hosts, &policy_backend.allow_host_lens, policy_backend.allow_host_count, 1));
    try std.testing.expectEqual(@as(usize, 0), dialog.checkedHostCount());
    try std.testing.expectEqualStrings("\u{2713} Allowed 2/2", dialog.success().?);

    // Focused fallback deny still works, then refresh prunes vanished checked hosts.
    dialog.selected_connection = 1;
    try dialog.handleKey(.space, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), dialog.checkedHostCount());
    try dialog.handleKey(.{ .char = 'b' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), fake.deny_calls);
    try std.testing.expectEqualStrings("\u{2713} Denied 1/1", dialog.success().?);

    try dialog.handleKey(.space, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), dialog.checkedHostCount());
    fake.fixtures.policy_log_json = "{\"updated_at\":null,\"allowed\":[{\"host\":\"fresh.example.com\",\"count\":1}],\"blocked\":[]}";
    try dialog.refreshFromBackend(sx);
    try std.testing.expectEqual(@as(usize, 0), dialog.checkedHostCount());
}

test "NET-POL-001.I8 batch deny partial failure preserves failed mark and reports sanitized counts" {
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-POL-001.I2#25cfe3cc)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = three_blocked_log_json,
        .policy_ls_json = "{\"rules\":[]}",
        .approvals_json = "[]",
    });
    var policy_backend = ConflictBackend{
        .fake = &fake,
        .conflicts_left = 0,
        .fail_deny_host = "beta.example.com",
    };
    const sx = policy_backend.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);

    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 3), dialog.checkedHostCount());
    try dialog.handleKey(.{ .char = 'b' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 3), policy_backend.deny_attempts);
    try std.testing.expectEqual(@as(usize, 2), fake.deny_calls);
    try std.testing.expectEqual(@as(usize, 1), dialog.checkedHostCount());
    try std.testing.expect(dialog.isHostChecked("beta.example.com"));
    try std.testing.expect(!dialog.isHostChecked("alpha.example.com"));
    try std.testing.expectEqualStrings("\u{2713} Denied 2/3", dialog.success().?);
    const err_text = dialog.inlineError() orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, err_text, "Denied 2/3 (1 failed)") != null);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "deny denied by daemon") != null);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "hijack") == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, err_text, 0x1b) == null);
    try std.testing.expectEqual(@as(usize, 2), fake.policy_list_calls);
    try std.testing.expectEqual(@as(usize, 2), fake.network_log_loads);
    try std.testing.expectEqual(@as(usize, 2), fake.approval_list_calls);
}

test "NET-POL-001.I8 batch allow partial failure keeps succeeded unmarked and failed checked" {
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-POL-001.I1#3f7471d6)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = three_blocked_log_json,
        .policy_ls_json = "{\"rules\":[]}",
        .approvals_json = "[]",
    });
    var policy_backend = ConflictBackend{
        .fake = &fake,
        .conflicts_left = 0,
        .fail_allow_host = "gamma.example.com",
    };
    const sx = policy_backend.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);

    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 3), policy_backend.allow_attempts);
    try std.testing.expectEqual(@as(usize, 2), fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 1), dialog.checkedHostCount());
    try std.testing.expect(dialog.isHostChecked("gamma.example.com"));
    try std.testing.expectEqualStrings("\u{2713} Allowed 2/3", dialog.success().?);
    const err_text = dialog.inlineError() orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, err_text, "Allowed 2/3 (1 failed)") != null);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "allow denied by daemon") != null);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "hijack") == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, err_text, 0x1b) == null);
}

test "NET-POL-001.I8 approvals tab checklist batch y/x and refresh pruning" {
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-APR-001.S3#9520b95c)
    const allocator = std.testing.allocator;
    const json =
        "[{\"id\":\"apr-1\",\"title\":\"First\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a1-allow\",\"label\":\"Allow\"},{\"id\":\"a1-dismiss\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"apr-2\",\"title\":\"Second\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a2-allow\",\"label\":\"Allow\"},{\"id\":\"a2-dismiss\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"apr-3\",\"title\":\"Third\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a3-allow\",\"label\":\"Allow\"},{\"id\":\"a3-dismiss\",\"label\":\"Dismiss\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .approvals_json = json,
        .policy_ls_json = "{\"rules\":[]}",
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
    });
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "s");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.approvals, dialog.section);
    try std.testing.expectEqual(@as(usize, 3), dialog.approvals.count());

    try dialog.handleKey(.space, .host_user_key, sx);
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, sx);
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, sx);
    try dialog.handleKey(.{ .char = ' ' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 2), dialog.approvals.checkedCount());
    try dialog.handleKey(.enter, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 2), fake.approval_responses);
    try std.testing.expectEqual(@as(usize, 1), dialog.approvals.count());
    try std.testing.expectEqualStrings("apr-2", dialog.approvals.itemAt(0).?.id());
    try std.testing.expectEqual(@as(usize, 0), dialog.approvals.checkedCount());
    try std.testing.expectEqualStrings("\u{2713} Approved 2/2", dialog.success().?);

    fake.fixtures.approvals_json =
        "[{\"id\":\"apr-1\",\"title\":\"First\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a1-allow\",\"label\":\"Allow\"},{\"id\":\"a1-dismiss\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"apr-2\",\"title\":\"Second\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a2-allow\",\"label\":\"Allow\"},{\"id\":\"a2-dismiss\",\"label\":\"Dismiss\"}]}]";
    try dialog.refreshFromBackend(sx);
    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 2), dialog.approvals.checkedCount());
    fake.fixtures.approvals_json =
        "[{\"id\":\"apr-2\",\"title\":\"Second\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a2-allow\",\"label\":\"Allow\"},{\"id\":\"a2-dismiss\",\"label\":\"Dismiss\"}]}]";
    try dialog.refreshFromBackend(sx);
    try std.testing.expectEqual(@as(usize, 1), dialog.approvals.checkedCount());
    try std.testing.expect(dialog.approvals.isChecked("apr-2"));
    try dialog.handleKey(.{ .char = 'x' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 0), dialog.approvals.count());
    try std.testing.expectEqualStrings("\u{2713} Dismissed 1/1", dialog.success().?);
}

test "NET-POL-001.I8 renderer shows connection/approval checkboxes and clips footers within borders" {
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-POL-001.I4#a3e5e0fb)
    const allocator = std.testing.allocator;
    const log_json = "{\"updated_at\":null,\"allowed\":[{\"host\":\"api.example.com\",\"count\":2}],\"blocked\":[{\"host\":\"evil.example.com\",\"count\":1}]}";
    const apr_json =
        "[{\"id\":\"apr-1\",\"title\":\"First request\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"opt-allow\",\"label\":\"Allow\"},{\"id\":\"opt-dismiss\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"apr-2\",\"title\":\"Second request\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"opt-allow\",\"label\":\"Allow\"},{\"id\":\"opt-dismiss\",\"label\":\"Dismiss\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_json,
        .policy_ls_json = "{\"rules\":[]}",
        .approvals_json = apr_json,
    });
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try dialog.handleKey(.space, .host_user_key, sx);

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    var renderer = NetworkDialogRenderer.init(allocator);
    defer renderer.deinit();
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const conn_text = try gatherScreen(allocator, &screen);
    defer allocator.free(conn_text);
    try std.testing.expect(std.mem.indexOf(u8, conn_text, "[x] api.example.com") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn_text, "[ ] evil.example.com") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn_text, "Space check") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn_text, "Shift+A all") != null);

    try dialog.handleKey(.tab, .host_user_key, sx);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try dialog.handleKey(.space, .host_user_key, sx);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const apr_text = try gatherScreen(allocator, &screen);
    defer allocator.free(apr_text);
    try std.testing.expect(std.mem.indexOf(u8, apr_text, "[x] First request") != null);
    try std.testing.expect(std.mem.indexOf(u8, apr_text, "[ ] Second request") != null);
    try std.testing.expect(std.mem.indexOf(u8, apr_text, "y/Enter approve") != null);
    try std.testing.expect(std.mem.indexOf(u8, apr_text, "x dismiss") != null);

    const widths = [_]u16{ 6, 8, 10, 16, 24, 40, 60, 80 };
    for ([_]Section{ .connections, .rules, .approvals }) |section| {
        dialog.section = section;
        for (widths) |width| {
            var small = try vaxis.Screen.init(allocator, .{ .rows = 12, .cols = width, .x_pixel = 0, .y_pixel = 0 });
            defer small.deinit(allocator);
            try renderer.drawIntoWindow(rootWindow(&small), &dialog);
            try std.testing.expectEqualStrings("\u{256D}", small.readCell(0, 0).?.char.grapheme);
            try std.testing.expectEqualStrings("\u{256E}", small.readCell(width - 1, 0).?.char.grapheme);
            try std.testing.expectEqualStrings("\u{2570}", small.readCell(0, 11).?.char.grapheme);
            try std.testing.expectEqualStrings("\u{256F}", small.readCell(width - 1, 11).?.char.grapheme);
            for (1..11) |row_usize| {
                const row: u16 = @intCast(row_usize);
                try std.testing.expectEqualStrings("\u{2502}", small.readCell(0, row).?.char.grapheme);
                try std.testing.expectEqualStrings("\u{2502}", small.readCell(width - 1, row).?.char.grapheme);
            }
            for (0..small.height) |row_usize| {
                for (0..small.width) |col_usize| {
                    const cell = small.readCell(@intCast(col_usize), @intCast(row_usize)).?;
                    try expectCellSafe(cell.char.grapheme);
                }
            }
        }
    }
}

test "NET-POL-001.S4 I8 batch connection and approval flows pass checkAllAllocationFailures" {
    // @test(NET-POL-001.S4#da66f60f)
    // @test(NET-POL-001.I8#e9c74b12)
    const Impl = struct {
        const log_json =
            "{\"updated_at\":null,\"allowed\":[],\"blocked\":[" ++
            "{\"host\":\"alpha.example.com\",\"count\":1},{\"host\":\"beta.example.com\",\"count\":1}]}";
        const apr_json =
            "[{\"id\":\"apr-1\",\"title\":\"First\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a1-allow\",\"label\":\"Allow\"},{\"id\":\"a1-dismiss\",\"label\":\"Dismiss\"}]}," ++
            "{\"id\":\"apr-2\",\"title\":\"Second\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a2-allow\",\"label\":\"Allow\"},{\"id\":\"a2-dismiss\",\"label\":\"Dismiss\"}]}]";
        fn run(allocator: std.mem.Allocator) !void {
            var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
                .policy_log_json = log_json,
                .policy_ls_json = "{\"rules\":[]}",
                .approvals_json = apr_json,
            });
            var policy_backend = ConflictBackend{ .fake = &fake, .conflicts_left = 0 };
            const sx = policy_backend.asBackend();
            var dialog = try NetworkDialog.init(allocator, "s");
            defer dialog.deinit();
            try dialog.refreshFromBackend(sx);
            try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);
            try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx);
            try dialog.handleKey(.tab, .host_user_key, sx);
            try dialog.handleKey(.tab, .host_user_key, sx);
            try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);
            try dialog.handleKey(.{ .char = 'y' }, .host_user_key, sx);
            var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
            defer screen.deinit(allocator);
            var renderer = NetworkDialogRenderer.init(allocator);
            defer renderer.deinit();
            try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

const batch_opposite_initial_ls =
    "{\"rules\":[{\"id\":\"beta-deny-old\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"deny\",\"resources\":[\"beta.example.com\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}]}";
const batch_opposite_refreshed_ls =
    "{\"rules\":[" ++
    "{\"id\":\"alpha-allow\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"alpha.example.com\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}," ++
    "{\"id\":\"beta-deny-fresh\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"deny\",\"resources\":[\"beta.example.com\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}]}";
const batch_opposite_refreshed_log =
    "{\"updated_at\":null,\"allowed\":[{\"host\":\"alpha.example.com\",\"count\":1}],\"blocked\":[" ++
    "{\"host\":\"beta.example.com\",\"count\":2,\"reason\":\"denied\"}," ++
    "{\"host\":\"gamma.example.com\",\"count\":1,\"reason\":\"denied\"}," ++
    "{\"host\":\"fresh.example.com\",\"count\":1,\"reason\":\"denied\"}]}";

fn expectConnectionHost(connections: []const sandbox.backend.NetworkLogEntry, host: []const u8, count: u64) !void {
    for (connections) |entry| {
        if (std.mem.eql(u8, entry.host, host)) {
            try std.testing.expectEqual(count, entry.count);
            return;
        }
    }
    return error.TestUnexpectedResult;
}

fn expectRuleId(rules: []const sandbox.backend.PolicyRule, id: []const u8) !void {
    for (rules) |rule| {
        if (rule.id) |rule_id| {
            if (std.mem.eql(u8, rule_id, id)) return;
        }
    }
    return error.TestUnexpectedResult;
}

test "NET-POL-001.I7 I8 E2 batch allow refreshes policy and logs before conflict prompt and cancel keeps refreshed state" {
    // @test(NET-POL-001.I7#f2e474de)
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-POL-001.E2#7acc63a5)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = three_blocked_log_json,
        .policy_ls_json = batch_opposite_initial_ls,
        .approvals_json = "[]",
    });
    var policy_backend = ConflictBackend{
        .fake = &fake,
        .conflicts_left = 0,
        .allow_updates_policy_ls = batch_opposite_refreshed_ls,
        .allow_updates_policy_log = batch_opposite_refreshed_log,
    };
    const sx = policy_backend.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 3), dialog.checkedHostCount());

    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    try std.testing.expectEqual(@as(usize, 1), policy_backend.allow_attempts);
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);
    try std.testing.expect(!dialog.isHostChecked("alpha.example.com"));
    try std.testing.expect(dialog.isHostChecked("beta.example.com"));
    try std.testing.expect(dialog.isHostChecked("gamma.example.com"));
    try std.testing.expectEqual(@as(usize, 1), dialog.pending_opposite.items.len);
    try std.testing.expectEqualStrings("beta-deny-fresh", dialog.pending_opposite.items[0].id.?);
    try expectRuleId(dialog.rules, "alpha-allow");
    try expectRuleId(dialog.rules, "beta-deny-fresh");
    try expectConnectionHost(dialog.connections, "fresh.example.com", 1);
    try expectConnectionHost(dialog.connections, "beta.example.com", 2);

    try dialog.handleKey(.escape, .host_user_key, sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 1), policy_backend.allow_host_count);
    try std.testing.expect(dialog.isHostChecked("beta.example.com"));
    try std.testing.expect(dialog.isHostChecked("gamma.example.com"));
    try std.testing.expectEqual(@as(usize, 0), dialog.pending_opposite.items.len);
    try expectRuleId(dialog.rules, "alpha-allow");
    try expectRuleId(dialog.rules, "beta-deny-fresh");
    try expectConnectionHost(dialog.connections, "fresh.example.com", 1);
    try std.testing.expectEqual(@as(usize, 1), fake.allow_calls);
}

test "NET-POL-001.I7 I8 E2 batch allow conflict confirm removes refreshed opposite rule by id, allows and unchecks host" {
    // @test(NET-POL-001.I7#f2e474de)
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-POL-001.E2#7acc63a5)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = three_blocked_log_json,
        .policy_ls_json = batch_opposite_initial_ls,
        .approvals_json = "[]",
    });
    var policy_backend = ConflictBackend{
        .fake = &fake,
        .conflicts_left = 0,
        .allow_updates_policy_ls = batch_opposite_refreshed_ls,
        .allow_updates_policy_log = batch_opposite_refreshed_log,
    };
    const sx = policy_backend.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);

    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 1), dialog.pending_opposite.items.len);
    try std.testing.expectEqualStrings("beta-deny-fresh", dialog.pending_opposite.items[0].id.?);
    try std.testing.expect(!dialog.isHostChecked("alpha.example.com"));
    try std.testing.expect(dialog.isHostChecked("beta.example.com"));
    try std.testing.expect(dialog.isHostChecked("gamma.example.com"));
    const list_calls_before = fake.policy_list_calls;
    const log_loads_before = fake.network_log_loads;
    const approval_lists_before = fake.approval_list_calls;

    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expect(!policy_backend.removed_was_resource);
    try std.testing.expectEqualStrings(
        "beta-deny-fresh",
        policy_backend.removed_resource[0..policy_backend.removed_resource_len],
    );
    try std.testing.expectEqual(@as(usize, 1), fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 2), fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 2), policy_backend.allow_attempts);
    try std.testing.expect(!dialog.isHostChecked("beta.example.com"));
    try std.testing.expect(dialog.isHostChecked("gamma.example.com"));
    try std.testing.expect(!dialog.isHostChecked("alpha.example.com"));
    try std.testing.expectEqualStrings("\u{2713} Allowed beta.example.com", dialog.success().?);
    try std.testing.expect(fake.policy_list_calls > list_calls_before);
    try std.testing.expect(fake.network_log_loads > log_loads_before);
    try std.testing.expect(fake.approval_list_calls > approval_lists_before);
}

test "NET-POL-001.I7 E2 batch allow refreshes on late conflict and confirm removes opposite rule, allows, unchecks" {
    // @test(NET-POL-001.I7#f2e474de)
    // @test(NET-POL-001.E2#7acc63a5)
    const allocator = std.testing.allocator;
    const initial_log =
        "{\"updated_at\":null,\"allowed\":[],\"blocked\":[" ++
        "{\"host\":\"alpha.example.com\",\"count\":1},{\"host\":\"beta.example.com\",\"count\":1}]}";
    const refreshed_log =
        "{\"updated_at\":null,\"allowed\":[{\"host\":\"alpha.example.com\",\"count\":1}],\"blocked\":[" ++
        "{\"host\":\"beta.example.com\",\"count\":2},{\"host\":\"fresh.example.com\",\"count\":1}]}";
    const late_ls =
        "{\"rules\":[{\"id\":\"rule-late\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"deny\",\"resources\":[\"beta.example.com\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}]}";
    var early_fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = "{\"rules\":[]}",
        .policy_log_json = initial_log,
        .approvals_json = "[]",
        .events_json = "",
    });
    var late_fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = late_ls,
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
        .approvals_json = "[]",
        .events_json = "",
    });
    var policy_backend = ConflictBackend{
        .fake = &early_fake,
        .conflicts_left = 1,
        .late_fake = &late_fake,
        .conflict_host = "beta.example.com",
        .allow_updates_policy_log = refreshed_log,
    };
    const sx = policy_backend.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 2), dialog.checkedHostCount());

    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    try std.testing.expect(dialog.pending_conflict_message != null);
    try std.testing.expect(std.mem.indexOf(u8, dialog.pending_conflict_message.?, "conflict") != null);
    try std.testing.expect(std.mem.indexOfScalar(u8, dialog.pending_conflict_message.?, 0x1b) == null);
    try std.testing.expect(std.mem.indexOf(u8, dialog.pending_conflict_message.?, "hijack") == null);
    try std.testing.expectEqual(@as(usize, 0), early_fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 0), late_fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 1), dialog.pending_opposite.items.len);
    try std.testing.expectEqualStrings("rule-late", dialog.pending_opposite.items[0].id.?);
    try std.testing.expect(!dialog.isHostChecked("alpha.example.com"));
    try std.testing.expect(dialog.isHostChecked("beta.example.com"));
    try expectRuleId(dialog.rules, "rule-late");
    try expectConnectionHost(dialog.connections, "fresh.example.com", 1);
    try expectConnectionHost(dialog.connections, "beta.example.com", 2);

    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expect(!policy_backend.removed_was_resource);
    try std.testing.expectEqualStrings(
        "rule-late",
        policy_backend.removed_resource[0..policy_backend.removed_resource_len],
    );
    try std.testing.expectEqual(@as(usize, 1), early_fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 2), early_fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 3), policy_backend.allow_attempts);
    try std.testing.expectEqual(@as(usize, 0), dialog.checkedHostCount());
    try std.testing.expect(!dialog.isHostChecked("beta.example.com"));
    try std.testing.expectEqualStrings("\u{2713} Allowed beta.example.com", dialog.success().?);
    try std.testing.expect(dialog.inlineError() == null);
}

test "NET-POL-001.I3 I8 batch allow rejects invalid flag-injection host alongside valid host" {
    // @test(NET-POL-001.I3#6b8b9d92)
    // @test(NET-POL-001.I8#e9c74b12)
    const allocator = std.testing.allocator;
    const log_json =
        "{\"updated_at\":null,\"allowed\":[],\"blocked\":[" ++
        "{\"host\":\"alpha.example.com\",\"count\":1},{\"host\":\"-evil.example.com\",\"count\":1}]}";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_json,
        .policy_ls_json = "{\"rules\":[]}",
        .approvals_json = "[]",
    });
    var policy_backend = ConflictBackend{ .fake = &fake, .conflicts_left = 0 };
    const sx = policy_backend.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 2), dialog.checkedHostCount());

    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), policy_backend.allow_attempts);
    try std.testing.expectEqual(@as(usize, 1), policy_backend.allow_host_count);
    try std.testing.expectEqual(@as(usize, 1), fake.allow_calls);
    try std.testing.expectEqualStrings(
        "alpha.example.com",
        ConflictBackend.recordedHost(&policy_backend.allow_hosts, &policy_backend.allow_host_lens, policy_backend.allow_host_count, 0),
    );
    try std.testing.expect(!dialog.isHostChecked("alpha.example.com"));
    try std.testing.expect(dialog.isHostChecked("-evil.example.com"));
    try std.testing.expectEqual(@as(usize, 1), dialog.checkedHostCount());
    try std.testing.expectEqualStrings("\u{2713} Allowed 1/2", dialog.success().?);
    const err_text = dialog.inlineError() orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, err_text, "Allowed 1/2 (1 failed)") != null);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "invalid hostname: initial hyphen") != null);
    try std.testing.expect(std.mem.indexOfScalar(u8, err_text, 0x1b) == null);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "hijack") == null);
}

test "NET-APR-001.I3 NetworkDialog renderer prioritizes notice over success for partial-skip approve" {
    // @test(NET-APR-001.I3#c1d58a35)
    const allocator = std.testing.allocator;
    const json =
        "[{\"id\":\"apr-ok\",\"title\":\"Valid\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"ok-allow\",\"label\":\"Allow\"},{\"id\":\"ok-dismiss\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"apr-skip\",\"title\":\"Dismiss only\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"skip-dismiss\",\"label\":\"Dismiss\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
        .policy_ls_json = "{\"rules\":[]}",
        .approvals_json = json,
    });
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "s");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.approvals, dialog.section);
    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);
    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), fake.approval_responses);
    try std.testing.expect(dialog.approvals.success() != null);
    try std.testing.expect(dialog.approvals.notice() != null);
    try std.testing.expect(std.mem.indexOf(u8, dialog.notice().?, "no grant option offered") != null);

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    var renderer = NetworkDialogRenderer.init(allocator);
    defer renderer.deinit();
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);

    const status_row: u16 = screen.height - 3;
    const line = try screenRowText(allocator, &screen, status_row);
    defer allocator.free(line);
    try std.testing.expect(std.mem.indexOf(u8, line, "skipped") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "no grant option offered") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "\u{2713}") == null);
    try std.testing.expectEqual(tui.tokens.warning_color.toVaxis(), screen.readCell(2, status_row).?.style.fg);
}

test "NET-APR-001.I3 NET-POL-001.I8 SessionDialogs vaxis Key space and Shift+A toggle both checklists" {
    // @test(NET-APR-001.I3#c1d58a35)
    // @test(NET-POL-001.I8#e9c74b12)
    const allocator = std.testing.allocator;
    const log_json =
        "{\"updated_at\":null,\"allowed\":[],\"blocked\":[" ++
        "{\"host\":\"alpha.example.com\",\"count\":1},{\"host\":\"beta.example.com\",\"count\":1}]}";
    const apr_json =
        "[{\"id\":\"apr-1\",\"title\":\"First\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"a1-allow\",\"label\":\"Allow\"},{\"id\":\"a1-dismiss\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"apr-2\",\"title\":\"Second\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"a2-allow\",\"label\":\"Allow\"},{\"id\":\"a2-dismiss\",\"label\":\"Dismiss\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_json,
        .policy_ls_json = "{\"rules\":[]}",
        .approvals_json = apr_json,
        .events_json = "",
    });
    const sx = fake.asBackend();
    const worker = try sandbox.events.EventWorker.start(allocator, sx, .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 10,
        .max_backoff_ms = 20,
        .terminate_timeout_ms = 100,
    });
    defer worker.deinit();
    var waited: usize = 0;
    while (waited < 3000 and !(worker.summary().initialized and worker.summary().resync_generation > 0)) : (waited += 5) {
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }
    var router = try tui.router.Router.init(allocator, .{
        .terminal = .{ .ctx = null, .vtable = &TestPort.vtable },
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();
    var bar = tui.status_bar.StatusBarState{};
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{
        .agent = "agent",
        .sandbox = "claude-demo",
        .writer = .{ .ctx = null, .writeFn = DummyOscWriter.write },
    });
    defer osc.deinit();
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = sx,
        .worker = worker,
        .sandbox_name = "claude-demo",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
    };
    var controller = SessionDialogs.init();
    defer controller.deinit();
    const provider = controller.provider();
    const open_fn = provider.vtable.open.?;
    const key_fn = provider.vtable.key.?;
    const space = vaxis.Key{ .codepoint = vaxis.Key.space };
    const shift_a = vaxis.Key{ .codepoint = 'a', .shifted_codepoint = 'A', .mods = .{ .shift = true } };

    open_fn(provider.ctx, &host, .approvals);
    try std.testing.expectEqual(@as(usize, 2), controller.notifs.?.approvals.count());
    key_fn(provider.ctx, &host, .approvals, space);
    try std.testing.expect(controller.notifs.?.approvals.isChecked("apr-1"));
    try std.testing.expectEqual(@as(usize, 1), controller.notifs.?.approvals.checkedCount());
    key_fn(provider.ctx, &host, .approvals, shift_a);
    try std.testing.expectEqual(@as(usize, 2), controller.notifs.?.approvals.checkedCount());
    key_fn(provider.ctx, &host, .approvals, shift_a);
    try std.testing.expectEqual(@as(usize, 0), controller.notifs.?.approvals.checkedCount());

    open_fn(provider.ctx, &host, .network);
    try std.testing.expectEqual(@as(usize, 2), controller.network.?.connectionCount());
    key_fn(provider.ctx, &host, .network, space);
    try std.testing.expect(controller.network.?.isHostChecked("alpha.example.com"));
    try std.testing.expectEqual(@as(usize, 1), controller.network.?.checkedHostCount());
    key_fn(provider.ctx, &host, .network, shift_a);
    try std.testing.expectEqual(@as(usize, 2), controller.network.?.checkedHostCount());
    key_fn(provider.ctx, &host, .network, shift_a);
    try std.testing.expectEqual(@as(usize, 0), controller.network.?.checkedHostCount());

    key_fn(provider.ctx, &host, .network, .{ .codepoint = vaxis.Key.tab });
    key_fn(provider.ctx, &host, .network, .{ .codepoint = vaxis.Key.tab });
    try std.testing.expectEqual(Section.approvals, controller.network.?.section);
    key_fn(provider.ctx, &host, .network, space);
    try std.testing.expect(controller.network.?.approvals.isChecked("apr-1"));
    try std.testing.expectEqual(@as(usize, 1), controller.network.?.approvals.checkedCount());
    key_fn(provider.ctx, &host, .network, shift_a);
    try std.testing.expectEqual(@as(usize, 2), controller.network.?.approvals.checkedCount());
    key_fn(provider.ctx, &host, .network, shift_a);
    try std.testing.expectEqual(@as(usize, 0), controller.network.?.approvals.checkedCount());
}

const GatedNetworkBackend = struct {
    policy_log_json: []const u8,
    policy_ls_json: []const u8,
    approvals_json: []const u8,
    gate_log: std.atomic.Value(bool) = .init(false),
    gate_policies: std.atomic.Value(bool) = .init(false),
    gate_allow: std.atomic.Value(bool) = .init(false),
    gate_approve: std.atomic.Value(bool) = .init(false),
    log_entered: std.atomic.Value(usize) = .init(0),
    policies_entered: std.atomic.Value(usize) = .init(0),
    allow_entered: std.atomic.Value(usize) = .init(0),
    approve_entered: std.atomic.Value(usize) = .init(0),
    allow_calls: std.atomic.Value(usize) = .init(0),
    approve_calls: std.atomic.Value(usize) = .init(0),
    allow_budget: std.atomic.Value(usize) = .init(0),

    fn from(ctx: ?*anyopaque) *GatedNetworkBackend {
        return @ptrCast(@alignCast(ctx.?));
    }

    fn asBackend(self: *GatedNetworkBackend) sandbox.backend.SbxBackend {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn waitFlag(flag: *std.atomic.Value(bool)) void {
        while (!flag.load(.acquire)) {
            std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
        }
    }

    fn waitBudget(budget: *std.atomic.Value(usize)) void {
        while (true) {
            const cur = budget.load(.acquire);
            if (cur > 0) {
                if (budget.cmpxchgWeak(cur, cur - 1, .acq_rel, .monotonic) == null) return;
                continue;
            }
            std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
        }
    }

    fn listSandboxes(_: ?*anyopaque, allocator: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.SandboxInfo) {
        const items = allocator.alloc(sandbox.backend.SandboxInfo, 0) catch return .{ .err = .{ .kind = .io_failed } };
        return .{ .ok = items };
    }
    fn loadNetworkLog(ctx: ?*anyopaque, allocator: std.mem.Allocator, _: []const u8) sandbox.backend.Outcome([]sandbox.backend.NetworkLogEntry) {
        const self = from(ctx);
        _ = self.log_entered.fetchAdd(1, .acq_rel);
        waitFlag(&self.gate_log);
        const items = sandbox.json_parsers.parsePolicyLog(allocator, self.policy_log_json) catch return .{ .err = .{ .kind = .malformed_json } };
        return .{ .ok = items };
    }
    fn listPolicies(ctx: ?*anyopaque, allocator: std.mem.Allocator, _: []const u8) sandbox.backend.Outcome([]sandbox.backend.PolicyRule) {
        const self = from(ctx);
        _ = self.policies_entered.fetchAdd(1, .acq_rel);
        waitFlag(&self.gate_policies);
        const items = sandbox.json_parsers.parsePolicyLs(allocator, self.policy_ls_json) catch return .{ .err = .{ .kind = .malformed_json } };
        return .{ .ok = items };
    }
    fn listApprovals(ctx: ?*anyopaque, allocator: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.ApprovalRequest) {
        const self = from(ctx);
        const items = sandbox.json_parsers.parseApprovalLs(allocator, self.approvals_json) catch return .{ .err = .{ .kind = .malformed_json } };
        return .{ .ok = items };
    }
    fn respondApproval(ctx: ?*anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        const self = from(ctx);
        _ = self.approve_entered.fetchAdd(1, .acq_rel);
        waitFlag(&self.gate_approve);
        _ = self.approve_calls.fetchAdd(1, .acq_rel);
        return .{ .ok = {} };
    }
    fn listSecrets(_: ?*anyopaque, allocator: std.mem.Allocator, _: []const u8) sandbox.backend.Outcome([]sandbox.backend.SecretEntry) {
        const items = allocator.alloc(sandbox.backend.SecretEntry, 0) catch return .{ .err = .{ .kind = .io_failed } };
        return .{ .ok = items };
    }
    fn setSecret(_: ?*anyopaque, _: std.mem.Allocator, _: []const u8, _: sandbox.backend.SetSecretOptions, secret: ?*security.secret_buf.DefaultSecretBuffer) sandbox.backend.Outcome(void) {
        if (secret) |buf| buf.wipe();
        return .{ .ok = {} };
    }
    fn removeSecret(_: ?*anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }
    fn allowNetwork(ctx: ?*anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        const self = from(ctx);
        _ = self.allow_entered.fetchAdd(1, .acq_rel);
        if (!self.gate_allow.load(.acquire)) waitBudget(&self.allow_budget);
        _ = self.allow_calls.fetchAdd(1, .acq_rel);
        return .{ .ok = {} };
    }
    fn denyNetwork(_: ?*anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }
    fn removeNetworkRule(_: ?*anyopaque, _: std.mem.Allocator, _: []const u8, _: sandbox.backend.RemoveRuleSelector) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }
    fn removeEnvironment(_: ?*anyopaque, _: std.mem.Allocator, _: []const []const u8) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }
    fn runEnvironment(_: ?*anyopaque, _: std.mem.Allocator, _: []const []const u8, _: []const []const u8) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }
    fn execEnvironment(_: ?*anyopaque, _: std.mem.Allocator, _: []const []const u8, _: []const []const u8) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }
    fn streamEvents(_: ?*anyopaque, _: std.mem.Allocator, _: sandbox.backend.EventCallback) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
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

fn waitForAtomicAtLeast(counter: *std.atomic.Value(usize), expected: usize) !void {
    for (0..500) |_| {
        if (counter.load(.acquire) >= expected) return;
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }
    return error.TestTimeout;
}

fn tickUntilIdle(provider: tui.session.DialogProvider, host: *tui.session.DialogHost, busy_ptr: anytype) !void {
    const tick_fn = provider.vtable.tick.?;
    for (0..500) |_| {
        tick_fn(provider.ctx, host);
        if (busy_ptr.* == null) return;
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }
    return error.TestTimeout;
}

test "SessionDialogs async loader displays animated live progress for open, batch allow, and approvals" {
    const allocator = std.testing.allocator;
    const log_json =
        "{\"updated_at\":null,\"allowed\":[],\"blocked\":[{\"host\":\"alpha.example.com\",\"count\":2},{\"host\":\"beta.example.com\",\"count\":1}]}";
    const approvals_json =
        "[{\"id\":\"apr-1\",\"title\":\"Allow gamma.example.com\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"opt-allow\",\"label\":\"Allow\"},{\"id\":\"opt-dismiss\",\"label\":\"Dismiss\"}]}]";

    var gated = GatedNetworkBackend{
        .policy_log_json = log_json,
        .policy_ls_json = "{\"rules\":[]}",
        .approvals_json = approvals_json,
    };
    const sx = gated.asBackend();
    var worker_fake = sandbox.fake_backend.FakeSbxBackend.init(.{});
    const worker = try sandbox.events.EventWorker.start(allocator, worker_fake.asBackend(), .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 10,
        .max_backoff_ms = 20,
        .terminate_timeout_ms = 100,
    });
    defer worker.deinit();

    var router = try tui.router.Router.init(allocator, .{
        .terminal = .{ .ctx = null, .vtable = &TestPort.vtable },
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();
    var bar = tui.status_bar.StatusBarState{};
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{
        .agent = "agent",
        .sandbox = "claude-demo",
        .writer = .{ .ctx = null, .writeFn = DummyOscWriter.write },
    });
    defer osc.deinit();
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = sx,
        .worker = worker,
        .sandbox_name = "claude-demo",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
        .async_jobs = true,
        .now_ms = 0,
    };

    var controller = SessionDialogs.init();
    defer controller.deinit();
    const provider = controller.provider();
    const open_fn = provider.vtable.open.?;
    const key_fn = provider.vtable.key.?;
    const draw_fn = provider.vtable.draw.?;

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 16, .cols = 88, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);

    // 1. Opening Network dialog shows live loader immediately before backend finishes.
    open_fn(provider.ctx, &host, .network);
    try std.testing.expect(controller.network_job != null);
    try std.testing.expect(host.dialog_busy);
    try waitForAtomicAtLeast(&gated.log_entered, 1);

    try std.testing.expect(draw_fn(provider.ctx, &host, rootWindow(&screen), .network));
    {
        const text = try gatherScreen(allocator, &screen);
        defer allocator.free(text);
        try std.testing.expect(std.mem.indexOf(u8, text, tui.loader.spinner_frames[0]) != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "Loading connections...") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "(no connections)") == null);
        try std.testing.expect(std.mem.indexOf(u8, text, "Processing...") != null);
    }

    // Advancing monotonic time animates the spinner frame.
    host.now_ms = tui.loader.frame_interval_ms * 3;
    try std.testing.expect(draw_fn(provider.ctx, &host, rootWindow(&screen), .network));
    {
        const text = try gatherScreen(allocator, &screen);
        defer allocator.free(text);
        try std.testing.expect(std.mem.indexOf(u8, text, tui.loader.spinner_frames[3]) != null);
    }

    // Release policy log -> worker transitions to loading active rules.
    gated.gate_log.store(true, .release);
    try waitForAtomicAtLeast(&gated.policies_entered, 1);
    try std.testing.expect(draw_fn(provider.ctx, &host, rootWindow(&screen), .network));
    {
        const text = try gatherScreen(allocator, &screen);
        defer allocator.free(text);
        try std.testing.expect(std.mem.indexOf(u8, text, "Loading active rules...") != null);
    }

    // Release policies -> job finishes on tick and populates connections.
    gated.gate_policies.store(true, .release);
    try tickUntilIdle(provider, &host, &controller.network_job);
    try std.testing.expect(host.needs_redraw);
    try std.testing.expect(!controller.network.?.loading.isActive());
    try std.testing.expectEqual(@as(usize, 2), controller.network.?.connectionCount());

    // 2. Check both hosts and press 'a' -> batch allow shows live 1/2 -> 2/2 progress.
    const shift_a = vaxis.Key{ .codepoint = 'a', .shifted_codepoint = 'A', .mods = .{ .shift = true } };
    key_fn(provider.ctx, &host, .network, shift_a);
    try std.testing.expectEqual(@as(usize, 2), controller.network.?.checkedHostCount());
    key_fn(provider.ctx, &host, .network, .{ .codepoint = 'a' });
    try std.testing.expect(controller.network_job != null);
    try waitForAtomicAtLeast(&gated.allow_entered, 1);

    // Extra keys while busy are ignored.
    key_fn(provider.ctx, &host, .network, .{ .codepoint = 'm' });
    try std.testing.expectEqual(Layer.root, controller.network.?.layer);

    try std.testing.expect(draw_fn(provider.ctx, &host, rootWindow(&screen), .network));
    {
        const text = try gatherScreen(allocator, &screen);
        defer allocator.free(text);
        try std.testing.expect(std.mem.indexOf(u8, text, "Allowing 1/2: alpha.example.com...") != null);
    }

    // Release first host -> worker moves to host 2/2.
    _ = gated.allow_budget.fetchAdd(1, .acq_rel);
    try waitForAtomicAtLeast(&gated.allow_entered, 2);
    try std.testing.expect(draw_fn(provider.ctx, &host, rootWindow(&screen), .network));
    {
        const text = try gatherScreen(allocator, &screen);
        defer allocator.free(text);
        try std.testing.expect(std.mem.indexOf(u8, text, "Allowing 2/2: beta.example.com...") != null);
    }

    // Release second host -> completes and renders green summary.
    _ = gated.allow_budget.fetchAdd(1, .acq_rel);
    try tickUntilIdle(provider, &host, &controller.network_job);
    try std.testing.expectEqual(@as(usize, 2), gated.allow_calls.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), controller.network.?.checkedHostCount());
    try std.testing.expect(draw_fn(provider.ctx, &host, rootWindow(&screen), .network));
    {
        const text = try gatherScreen(allocator, &screen);
        defer allocator.free(text);
        try std.testing.expect(std.mem.indexOf(u8, text, "\u{2713} Allowed 2/2") != null);
    }

    // 3. Approvals dialog async open + approve shows loader and updates counters.
    open_fn(provider.ctx, &host, .approvals);
    try tickUntilIdle(provider, &host, &controller.approvals_job);
    try std.testing.expectEqual(@as(usize, 1), controller.notifs.?.approvals.count());

    key_fn(provider.ctx, &host, .approvals, .{ .codepoint = 'y' });
    try std.testing.expect(controller.approvals_job != null);
    try waitForAtomicAtLeast(&gated.approve_entered, 1);
    try std.testing.expect(draw_fn(provider.ctx, &host, rootWindow(&screen), .approvals));
    {
        const text = try gatherScreen(allocator, &screen);
        defer allocator.free(text);
        try std.testing.expect(std.mem.indexOf(u8, text, "Approving Allow gamma.example.com...") != null);
    }
    gated.gate_approve.store(true, .release);
    try tickUntilIdle(provider, &host, &controller.approvals_job);
    try std.testing.expectEqual(@as(usize, 1), gated.approve_calls.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), controller.notifs.?.approvals.count());
    try std.testing.expectEqual(@as(u32, 0), bar.open_approvals);

    provider.vtable.shutdown.?(provider.ctx);
}

test "NET-POL-001.I9 S5 Connections renders allowed host green with red historical blocked count and green ALLOWED badge" {
    // @test(NET-POL-001.I9#24810f6b)
    // @test(NET-POL-001.S5#b9c360ba)
    const allocator = std.testing.allocator;
    const log_json =
        "{\"updated_at\":null,\"allowed\":[],\"blocked\":[" ++
        "{\"host\":\"api.github.com:443\",\"count\":2,\"reason\":\"denied\"}," ++
        "{\"host\":\"blocked.evil:443\",\"count\":3,\"reason\":\"denied\"}]}";
    const ls_json =
        "{\"rules\":[" ++
        "{\"id\":\"allow-api\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"api.github.com:443\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}," ++
        "{\"id\":\"deny-evil\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"deny\",\"resources\":[\"blocked.evil:443\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}]}";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_json,
        .policy_ls_json = ls_json,
        .approvals_json = "[]",
    });
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(fake.asBackend());
    var renderer = NetworkDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expect(dialog.visible_rows > 1);

    var api_row: ?u16 = null;
    var evil_row: ?u16 = null;
    for (0..screen.height) |row_usize| {
        const row: u16 = @intCast(row_usize);
        const line = try screenRowText(allocator, &screen, row);
        defer allocator.free(line);
        if (std.mem.indexOf(u8, line, "api.github.com:443") != null) api_row = row;
        if (std.mem.indexOf(u8, line, "blocked.evil:443") != null) evil_row = row;
    }
    const api = api_row orelse return error.TestUnexpectedResult;
    const evil = evil_row orelse return error.TestUnexpectedResult;
    const api_line = try screenRowText(allocator, &screen, api);
    defer allocator.free(api_line);
    try std.testing.expect(std.mem.indexOf(u8, api_line, "api.github.com:443 (blocked x2) [ALLOWED]") != null);
    try std.testing.expect(screenRowHasStyledAscii(&screen, api, "api.github.com:443", tui.tokens.dark_theme.success));
    try std.testing.expect(screenRowHasStyledAscii(&screen, api, "(blocked x2)", tui.tokens.dark_theme.danger));
    try std.testing.expect(screenRowHasStyledAscii(&screen, api, "[ALLOWED]", tui.tokens.dark_theme.success));

    const evil_line = try screenRowText(allocator, &screen, evil);
    defer allocator.free(evil_line);
    try std.testing.expect(std.mem.indexOf(u8, evil_line, "blocked.evil:443 (blocked x3) [DENIED]") != null);
    try std.testing.expect(screenRowHasStyledAscii(&screen, evil, "blocked.evil:443", tui.tokens.dark_theme.danger));
    try std.testing.expect(screenRowHasStyledAscii(&screen, evil, "(blocked x3)", tui.tokens.dark_theme.danger));
    try std.testing.expect(screenRowHasStyledAscii(&screen, evil, "[DENIED]", tui.tokens.dark_theme.danger));

    // Exact per-cell colors: the host URL cells are green, count red, badge green.
    var host_col: u16 = 0;
    while (host_col < screen.width) : (host_col += 1) {
        const cell = screen.readCell(host_col, api).?;
        if (cell.char.grapheme.len == 1 and cell.char.grapheme[0] == 'a') break;
    }
    try std.testing.expect(host_col < screen.width);
    try std.testing.expectEqual(tui.tokens.dark_theme.success.toVaxis(), screen.readCell(host_col, api).?.style.fg);
    var count_col: u16 = 0;
    while (count_col < screen.width) : (count_col += 1) {
        const cell = screen.readCell(count_col, api).?;
        if (cell.char.grapheme.len == 1 and cell.char.grapheme[0] == '(') break;
    }
    try std.testing.expect(count_col < screen.width);
    try std.testing.expectEqual(tui.tokens.dark_theme.danger.toVaxis(), screen.readCell(count_col, api).?.style.fg);
}

test "NET-POL-001.I9 outer deny shadows sandbox allow and renders host, blocked count, and DENIED in danger red" {
    // @test(NET-POL-001.I9#24810f6b)
    // @test(NET-POL-001.I4#a3e5e0fb)
    const allocator = std.testing.allocator;
    const log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[{\"host\":\"api.github.com:443\",\"count\":2,\"reason\":\"denied\"}]}";
    const scope_values = [_][]const u8{ "global", "org:platform", "kit:base" };
    for (scope_values) |scope| {
        const ls_json = try std.fmt.allocPrint(
            allocator,
            "{{\"rules\":[" ++
                "{{\"id\":\"allow-api\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"api.github.com:443\"],\"editable\":true,\"status\":\"active\",\"provenance\":{{\"created_via\":\"added\"}}}}," ++
                "{{\"id\":\"deny-outer\",\"scope\":\"{s}\",\"resource_type\":\"network\",\"decision\":\"deny\",\"resources\":[\"api.github.com\"],\"editable\":false,\"status\":\"active\"}}]}}",
            .{scope},
        );
        defer allocator.free(ls_json);
        var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
            .policy_log_json = log_json,
            .policy_ls_json = ls_json,
            .approvals_json = "[]",
        });
        var dialog = try NetworkDialog.init(allocator, "claude-demo");
        defer dialog.deinit();
        try dialog.refreshFromBackend(fake.asBackend());
        var renderer = NetworkDialogRenderer.init(allocator);
        defer renderer.deinit();
        var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
        defer screen.deinit(allocator);
        try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
        const row = (try screenRowContaining(allocator, &screen, "api.github.com:443")) orelse return error.TestUnexpectedResult;
        const line = try screenRowText(allocator, &screen, row);
        defer allocator.free(line);
        try std.testing.expect(std.mem.indexOf(u8, line, "api.github.com:443") != null);
        try std.testing.expect(std.mem.indexOf(u8, line, "(blocked x2)") != null);
        try std.testing.expect(std.mem.indexOf(u8, line, "[DENIED]") != null);
        try std.testing.expect(std.mem.indexOf(u8, line, "[ALLOWED]") == null);
        try std.testing.expect(screenRowHasStyledAscii(&screen, row, "api.github.com:443", tui.tokens.dark_theme.danger));
        try std.testing.expect(screenRowHasStyledAscii(&screen, row, "(blocked x2)", tui.tokens.dark_theme.danger));
        try std.testing.expect(screenRowHasStyledAscii(&screen, row, "[DENIED]", tui.tokens.dark_theme.danger));
        try std.testing.expect(!screenRowHasStyledAscii(&screen, row, "api.github.com:443", tui.tokens.dark_theme.success));
        try std.testing.expect(!screenRowHasStyledAscii(&screen, row, "[DENIED]", tui.tokens.dark_theme.success));
    }
}

test "NET-POL-001.I8 TUI-NAV-001.I7 NetworkDialog rendered scroll window advances on PageDown/PageUp using computed visible_rows" {
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(TUI-NAV-001.I7#ac3ac8ac)
    const allocator = std.testing.allocator;
    var log_buf: std.ArrayList(u8) = .empty;
    defer log_buf.deinit(allocator);
    try log_buf.appendSlice(allocator, "{\"updated_at\":null,\"allowed\":[],\"blocked\":[");
    for (0..12) |i| {
        if (i > 0) try log_buf.append(allocator, ',');
        const entry = try std.fmt.allocPrint(allocator, "{{\"host\":\"host{d}.example.com\",\"count\":1,\"reason\":\"denied\"}}", .{i});
        defer allocator.free(entry);
        try log_buf.appendSlice(allocator, entry);
    }
    try log_buf.appendSlice(allocator, "]}");
    var ls_buf: std.ArrayList(u8) = .empty;
    defer ls_buf.deinit(allocator);
    try ls_buf.appendSlice(allocator, "{\"rules\":[");
    for (0..12) |i| {
        if (i > 0) try ls_buf.append(allocator, ',');
        const rule = try std.fmt.allocPrint(
            allocator,
            "{{\"id\":\"rule-{d}\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"rule{d}.example.com\"],\"editable\":true,\"status\":\"active\"}}",
            .{ i, i },
        );
        defer allocator.free(rule);
        try ls_buf.appendSlice(allocator, rule);
    }
    try ls_buf.appendSlice(allocator, "]}");
    var apr_buf: std.ArrayList(u8) = .empty;
    defer apr_buf.deinit(allocator);
    try apr_buf.appendSlice(allocator, "[");
    for (0..12) |i| {
        if (i > 0) try apr_buf.append(allocator, ',');
        const apr = try std.fmt.allocPrint(
            allocator,
            "{{\"id\":\"apr-{d}\",\"title\":\"Request {d}\",\"sandbox_name\":\"claude-demo\",\"options\":[{{\"id\":\"allow-{d}\",\"label\":\"Allow\"}},{{\"id\":\"dismiss-{d}\",\"label\":\"Dismiss\"}}]}}",
            .{ i, i, i, i },
        );
        defer allocator.free(apr);
        try apr_buf.appendSlice(allocator, apr);
    }
    try apr_buf.appendSlice(allocator, "]");
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_buf.items,
        .policy_ls_json = ls_buf.items,
        .approvals_json = apr_buf.items,
    });
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    var renderer = NetworkDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 12, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try std.testing.expectEqual(notifs_dialog.Key.page_up, SessionDialogs.mapNotifsKey(.{ .codepoint = vaxis.Key.page_up }).?);
    try std.testing.expectEqual(notifs_dialog.Key.page_down, SessionDialogs.mapNotifsKey(.{ .codepoint = vaxis.Key.page_down }).?);

    // Connections: select row 1, then a page jump uses renderer-computed visible_rows.
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), dialog.selected_connection);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expectEqual(@as(usize, 6), dialog.visible_rows);
    {
        const before = try gatherScreen(allocator, &screen);
        defer allocator.free(before);
        try std.testing.expect(std.mem.indexOf(u8, before, "host0.example.com") != null);
        try std.testing.expect(std.mem.indexOf(u8, before, "host6.example.com") == null);
    }
    try dialog.handleKey(.page_down, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 6), dialog.selected_connection);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    {
        const after = try gatherScreen(allocator, &screen);
        defer allocator.free(after);
        try std.testing.expect(std.mem.indexOf(u8, after, "host0.example.com") == null);
        try std.testing.expect(std.mem.indexOf(u8, after, "host6.example.com") != null);
    }
    try dialog.handleKey(.page_up, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), dialog.selected_connection);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    {
        const back = try gatherScreen(allocator, &screen);
        defer allocator.free(back);
        try std.testing.expect(std.mem.indexOf(u8, back, "host0.example.com") != null);
        try std.testing.expect(std.mem.indexOf(u8, back, "host6.example.com") == null);
    }

    // Active Rules.
    try dialog.handleKey(.tab, .host_user_key, sx);
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), dialog.selected_rule);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expectEqual(@as(usize, 6), dialog.visible_rows);
    {
        const before = try gatherScreen(allocator, &screen);
        defer allocator.free(before);
        try std.testing.expect(std.mem.indexOf(u8, before, "rule0.example.com") != null);
        try std.testing.expect(std.mem.indexOf(u8, before, "rule6.example.com") == null);
    }
    try dialog.handleKey(.page_down, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 6), dialog.selected_rule);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    {
        const after = try gatherScreen(allocator, &screen);
        defer allocator.free(after);
        try std.testing.expect(std.mem.indexOf(u8, after, "rule0.example.com") == null);
        try std.testing.expect(std.mem.indexOf(u8, after, "rule6.example.com") != null);
    }
    try dialog.handleKey(.page_up, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), dialog.selected_rule);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    {
        const back = try gatherScreen(allocator, &screen);
        defer allocator.free(back);
        try std.testing.expect(std.mem.indexOf(u8, back, "rule0.example.com") != null);
    }

    // Approvals.
    try dialog.handleKey(.tab, .host_user_key, sx);
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), dialog.approvals.selectedIndex());
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expectEqual(@as(usize, 6), dialog.visible_rows);
    {
        const before = try gatherScreen(allocator, &screen);
        defer allocator.free(before);
        try std.testing.expect(std.mem.indexOf(u8, before, "Request 0") != null);
        try std.testing.expect(std.mem.indexOf(u8, before, "Request 6") == null);
    }
    try dialog.handleKey(.page_down, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 6), dialog.approvals.selectedIndex());
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    {
        const after = try gatherScreen(allocator, &screen);
        defer allocator.free(after);
        try std.testing.expect(std.mem.indexOf(u8, after, "Request 0") == null);
        try std.testing.expect(std.mem.indexOf(u8, after, "Request 6") != null);
    }
    try dialog.handleKey(.page_up, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), dialog.approvals.selectedIndex());
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    {
        const back = try gatherScreen(allocator, &screen);
        defer allocator.free(back);
        try std.testing.expect(std.mem.indexOf(u8, back, "Request 0") != null);
    }
}

test "NET-POL-001.I8 TUI-NAV-001.I7 NetworkDialog PageUp/PageDown across Connections, Active Rules, and Approvals with authz" {
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(TUI-NAV-001.I7#ac3ac8ac)
    const allocator = std.testing.allocator;
    var log_buf: std.ArrayList(u8) = .empty;
    defer log_buf.deinit(allocator);
    try log_buf.appendSlice(allocator, "{\"updated_at\":null,\"allowed\":[],\"blocked\":[");
    for (0..9) |i| {
        if (i > 0) try log_buf.append(allocator, ',');
        const entry = try std.fmt.allocPrint(allocator, "{{\"host\":\"host{d}.example.com\",\"count\":1,\"reason\":\"denied\"}}", .{i});
        defer allocator.free(entry);
        try log_buf.appendSlice(allocator, entry);
    }
    try log_buf.appendSlice(allocator, "]}");
    var ls_buf: std.ArrayList(u8) = .empty;
    defer ls_buf.deinit(allocator);
    try ls_buf.appendSlice(allocator, "{\"rules\":[");
    for (0..9) |i| {
        if (i > 0) try ls_buf.append(allocator, ',');
        const rule = try std.fmt.allocPrint(
            allocator,
            "{{\"id\":\"rule-{d}\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"rule{d}.example.com\"],\"editable\":true,\"status\":\"active\"}}",
            .{ i, i },
        );
        defer allocator.free(rule);
        try ls_buf.appendSlice(allocator, rule);
    }
    try ls_buf.appendSlice(allocator, "]}");
    var apr_buf: std.ArrayList(u8) = .empty;
    defer apr_buf.deinit(allocator);
    try apr_buf.appendSlice(allocator, "[");
    for (0..9) |i| {
        if (i > 0) try apr_buf.append(allocator, ',');
        const apr = try std.fmt.allocPrint(
            allocator,
            "{{\"id\":\"apr-{d}\",\"title\":\"Request {d}\",\"sandbox_name\":\"claude-demo\",\"options\":[{{\"id\":\"allow-{d}\",\"label\":\"Allow\"}},{{\"id\":\"dismiss-{d}\",\"label\":\"Dismiss\"}}]}}",
            .{ i, i, i, i },
        );
        defer allocator.free(apr);
        try apr_buf.appendSlice(allocator, apr);
    }
    try apr_buf.appendSlice(allocator, "]");
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_buf.items,
        .policy_ls_json = ls_buf.items,
        .approvals_json = apr_buf.items,
    });
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    dialog.visible_rows = 4; // page size = 3

    try std.testing.expectEqual(Key.page_down, SessionDialogs.mapKey(.{ .codepoint = vaxis.Key.page_down }).?);
    try std.testing.expectEqual(Key.page_up, SessionDialogs.mapKey(.{ .codepoint = vaxis.Key.page_up }).?);
    try std.testing.expectEqual(notifs_dialog.Key.page_up, SessionDialogs.mapNotifsKey(.{ .codepoint = vaxis.Key.page_up }).?);
    try std.testing.expectEqual(notifs_dialog.Key.page_down, SessionDialogs.mapNotifsKey(.{ .codepoint = vaxis.Key.page_down }).?);

    // Connections page movement clamps at bounds and rejects non-host origins.
    try dialog.handleKey(.page_down, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 3), dialog.selected_connection);
    try dialog.handleKey(.page_down, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 6), dialog.selected_connection);
    try dialog.handleKey(.page_down, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 8), dialog.selected_connection);
    try dialog.handleKey(.page_up, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 5), dialog.selected_connection);
    try std.testing.expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.page_down, .daemon_event, sx));
    try std.testing.expectEqual(@as(usize, 5), dialog.selected_connection);

    // Active Rules tab.
    try dialog.handleKey(.tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.rules, dialog.section);
    try dialog.handleKey(.page_down, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 3), dialog.selected_rule);
    try dialog.handleKey(.page_down, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 6), dialog.selected_rule);
    try dialog.handleKey(.page_up, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 3), dialog.selected_rule);

    // Approvals tab.
    try dialog.handleKey(.tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.approvals, dialog.section);
    try dialog.handleKey(.page_down, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 3), dialog.approvals.selectedIndex());
    try dialog.handleKey(.page_down, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 6), dialog.approvals.selectedIndex());
    try dialog.handleKey(.page_up, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 3), dialog.approvals.selectedIndex());
}

test "NET-POL-001.I9 TUI-NAV-001.I7 NetworkDialog renders active light theme surfaces, borders, selection, and row colors" {
    // @test(NET-POL-001.I9#24810f6b)
    // @test(TUI-NAV-001.I7#ac3ac8ac)
    const allocator = std.testing.allocator;
    const previous = tui.tokens.activeTheme();
    defer tui.tokens.setActiveTheme(previous);
    tui.tokens.setActiveTheme(tui.tokens.light_theme);
    const light = tui.tokens.light_theme;
    const log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[{\"host\":\"api.github.com:443\",\"count\":2,\"reason\":\"denied\"}]}";
    const ls_json = "{\"rules\":[{\"id\":\"allow-api\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"api.github.com:443\"],\"editable\":true,\"status\":\"active\"}]}";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_json,
        .policy_ls_json = ls_json,
        .approvals_json = "[]",
    });
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(fake.asBackend());
    var renderer = NetworkDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expectEqual(light.border_dialog.toVaxis(), screen.readCell(0, 0).?.style.fg);
    try std.testing.expectEqual(light.surface_panel.toVaxis(), screen.readCell(1, 1).?.style.bg);
    // Selected connection row uses the active selection surface.
    const selected_cell = screen.readCell(2, 3).?;
    try std.testing.expectEqual(light.surface_selection.toVaxis(), selected_cell.style.bg);
    try std.testing.expect(screenRowHasStyledAscii(&screen, 3, "api.github.com:443", light.success));
    try std.testing.expect(screenRowHasStyledAscii(&screen, 3, "(blocked x2)", light.danger));
    try std.testing.expect(screenRowHasStyledAscii(&screen, 3, "[ALLOWED]", light.success));

    // Confirm modal uses the active danger border token.
    dialog.layer = .confirm;
    dialog.pending_kind = .conflict;
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expectEqual(light.border_danger.toVaxis(), screen.readCell(0, 0).?.style.fg);
}

test "NET-POL-001.I9 renderer I9 path passes checkAllAllocationFailures without leaks" {
    // @test(NET-POL-001.I9#24810f6b)
    const Impl = struct {
        const log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[{\"host\":\"api.github.com:443\",\"count\":2,\"reason\":\"denied\"}]}";
        const ls_json = "{\"rules\":[{\"id\":\"allow-api\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"api.github.com:443\"],\"editable\":true,\"status\":\"active\"}]}";
        fn run(allocator: std.mem.Allocator) !void {
            var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
                .policy_log_json = log_json,
                .policy_ls_json = ls_json,
                .approvals_json = "[]",
            });
            var dialog = try NetworkDialog.init(allocator, "claude-demo");
            defer dialog.deinit();
            try dialog.refreshFromBackend(fake.asBackend());
            try dialog.handleKey(.page_down, .host_user_key, fake.asBackend());
            var screen = try vaxis.Screen.init(allocator, .{ .rows = 16, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
            defer screen.deinit(allocator);
            var renderer = NetworkDialogRenderer.init(allocator);
            defer renderer.deinit();
            try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

test "NET-POL-001.I8 TUI-NAV-001.I8 NetworkDialog Shift+Tab reverse-cycles tabs and manual mode with authz" {
    // @test(TUI-NAV-001.I8#020bb9bb)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{});
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();

    try std.testing.expectEqual(Key.shift_tab, SessionDialogs.mapKey(.{ .codepoint = vaxis.Key.tab, .mods = .{ .shift = true } }).?);
    try std.testing.expectEqual(notifs_dialog.Key.shift_tab, SessionDialogs.mapNotifsKey(.{ .codepoint = vaxis.Key.tab, .mods = .{ .shift = true } }).?);
    try std.testing.expectEqual(Key.tab, SessionDialogs.mapKey(.{ .codepoint = vaxis.Key.tab }).?);
    try std.testing.expectEqual(notifs_dialog.Key.tab, SessionDialogs.mapNotifsKey(.{ .codepoint = vaxis.Key.tab }).?);

    try std.testing.expectEqual(Section.connections, dialog.section);
    try dialog.handleKey(.shift_tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.approvals, dialog.section);
    try dialog.handleKey(.shift_tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.rules, dialog.section);
    try dialog.handleKey(.shift_tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.connections, dialog.section);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.rules, dialog.section);
    try dialog.handleKey(.shift_tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.connections, dialog.section);

    try dialog.handleKey(.{ .char = 'm' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.sub_form, dialog.layer);
    try std.testing.expectEqual(sandbox.backend.Decision.allow, dialog.manual_mode);
    try dialog.handleKey(.shift_tab, .host_user_key, sx);
    try std.testing.expectEqual(sandbox.backend.Decision.deny, dialog.manual_mode);
    try dialog.handleKey(.shift_tab, .host_user_key, sx);
    try std.testing.expectEqual(sandbox.backend.Decision.allow, dialog.manual_mode);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try std.testing.expectEqual(sandbox.backend.Decision.deny, dialog.manual_mode);

    try std.testing.expectError(
        error.ExplicitHostUserActionRequired,
        dialog.handleKey(.shift_tab, .daemon_event, sx),
    );
    try std.testing.expectEqual(sandbox.backend.Decision.deny, dialog.manual_mode);
}

test "SessionDialogs live-syncs open approvals and network dialogs from worker updates" {
    // @test(NET-APR-002.I1#4f017c96)
    // @test(NET-APR-002.I3#099f05f2)
    const allocator = std.testing.allocator;
    const one_approval =
        "[{\"id\":\"apr-1\",\"title\":\"First\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"allow-1\",\"label\":\"Allow\"},{\"id\":\"dismiss-1\",\"label\":\"Dismiss\"}]}]";
    const two_approvals =
        "[{\"id\":\"apr-1\",\"title\":\"First\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"allow-1\",\"label\":\"Allow\"},{\"id\":\"dismiss-1\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"apr-2\",\"title\":\"Second\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"allow-2\",\"label\":\"Allow\"},{\"id\":\"dismiss-2\",\"label\":\"Dismiss\"}]}]";
    const initial_log =
        "{\"updated_at\":null,\"allowed\":[],\"blocked\":[{\"host\":\"old.example.com\",\"count\":1,\"reason\":\"denied\"}]}";
    const refreshed_log =
        "{\"updated_at\":null,\"allowed\":[],\"blocked\":[{\"host\":\"old.example.com\",\"count\":1,\"reason\":\"denied\"},{\"host\":\"live.example.com:443\",\"count\":2,\"reason\":\"denied\"}]}";

    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = "{\"rules\":[]}",
        .policy_log_json = initial_log,
        .approvals_json = one_approval,
        .events_json = "",
    });
    const sx = fake.asBackend();
    const worker = try sandbox.events.EventWorker.start(allocator, sx, .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 10,
        .max_backoff_ms = 20,
        .terminate_timeout_ms = 100,
    });
    defer worker.deinit();
    var waited: usize = 0;
    while (waited < 3000) : (waited += 5) {
        const summary = worker.summary();
        if (summary.initialized and summary.resync_generation > 0) break;
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }

    var router = try tui.router.Router.init(allocator, .{
        .terminal = .{ .ctx = null, .vtable = &TestPort.vtable },
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();
    var bar = tui.status_bar.StatusBarState{};
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{
        .agent = "agent",
        .sandbox = "claude-demo",
        .writer = .{ .ctx = null, .writeFn = DummyOscWriter.write },
    });
    defer osc.deinit();
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = sx,
        .worker = worker,
        .sandbox_name = "claude-demo",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
    };
    var controller = SessionDialogs.init();
    defer controller.deinit();
    const provider = controller.provider();
    const open_fn = provider.vtable.open.?;
    const close_fn = provider.vtable.close.?;
    const tick_fn = provider.vtable.tick.?;

    // Open Approvals & Notifs, then change worker snapshot externally and tick.
    open_fn(provider.ctx, &host, .approvals);
    try std.testing.expectEqual(@as(usize, 1), controller.notifs.?.approvals.count());
    fake.fixtures.approvals_json = two_approvals;
    try worker.runFullResyncNow(.reconnect);
    tick_fn(provider.ctx, &host);
    try std.testing.expectEqual(@as(usize, 2), controller.notifs.?.approvals.count());
    try std.testing.expectEqualStrings("apr-2", controller.notifs.?.approvals.itemAt(1).?.id());
    close_fn(provider.ctx, .approvals);

    // Open Network and verify live approval + connection log updates.
    open_fn(provider.ctx, &host, .network);
    try std.testing.expectEqual(@as(usize, 2), controller.network.?.approvals.count());
    try std.testing.expectEqual(@as(usize, 1), controller.network.?.connectionCount());
    fake.fixtures.policy_log_json = refreshed_log;
    fake.fixtures.approvals_json = one_approval;
    try worker.runFullResyncNow(.reconnect);
    tick_fn(provider.ctx, &host);
    try std.testing.expectEqual(@as(usize, 1), controller.network.?.approvals.count());
    try std.testing.expectEqualStrings("apr-1", controller.network.?.approvals.itemAt(0).?.id());
    try std.testing.expectEqual(@as(usize, 2), controller.network.?.connectionCount());
}

test "SessionDialogs live blocked events update an open Network dialog connection list" {
    // @test(NET-APR-002.I2#ba7a5fd9)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = "{\"rules\":[]}",
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[{\"host\":\"old.example.com\",\"count\":1,\"reason\":\"denied\"}]}",
        .approvals_json = "[]",
    });
    const sx = fake.asBackend();
    const worker = try sandbox.events.EventWorker.start(allocator, sx, .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 10,
        .max_backoff_ms = 20,
        .terminate_timeout_ms = 100,
    });
    defer worker.deinit();
    var router = try tui.router.Router.init(allocator, .{
        .terminal = .{ .ctx = null, .vtable = &TestPort.vtable },
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();
    var bar = tui.status_bar.StatusBarState{};
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{
        .agent = "agent",
        .sandbox = "claude-demo",
        .writer = .{ .ctx = null, .writeFn = DummyOscWriter.write },
    });
    defer osc.deinit();
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = sx,
        .worker = worker,
        .sandbox_name = "claude-demo",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
    };
    var controller = SessionDialogs.init();
    defer controller.deinit();
    const provider = controller.provider();
    provider.vtable.open.?(provider.ctx, &host, .network);
    try std.testing.expectEqual(@as(usize, 1), controller.network.?.connectionCount());

    var ev = sandbox.backend.Event{
        .event_type = @constCast("policy.network"),
        .sandbox_name = @constCast("claude-demo"),
        .action = @constCast("blocked"),
        .host = @constCast("fresh.example.com:443"),
        .message = @constCast("No matching allow rule"),
        .seq = 1,
        .count = 2,
    };
    provider.vtable.event.?(provider.ctx, &host, &ev);
    try std.testing.expectEqual(@as(usize, 2), controller.network.?.connectionCount());
    var fresh: ?*const sandbox.backend.NetworkLogEntry = null;
    for (controller.network.?.connections) |*entry| {
        if (std.mem.eql(u8, entry.host, "fresh.example.com:443")) fresh = entry;
    }
    try std.testing.expect(fresh != null);
    try std.testing.expectEqual(sandbox.backend.Decision.deny, fresh.?.decision);
    try std.testing.expectEqual(@as(u64, 2), fresh.?.count);

    ev.count = 2;
    provider.vtable.event.?(provider.ctx, &host, &ev);
    try std.testing.expectEqual(@as(usize, 2), controller.network.?.connectionCount());
    for (controller.network.?.connections) |*entry| {
        if (std.mem.eql(u8, entry.host, "fresh.example.com:443")) fresh = entry;
    }
    try std.testing.expectEqual(@as(u64, 3), fresh.?.count);
}

test "REVIEW-BUG network live blocked event duplicates host:port connection entry" {
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = "{\"rules\":[]}",
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[{\"host\":\"registry.npmjs.org\",\"count\":3}]}",
        .approvals_json = "[]",
    });
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.loadFromBackend(fake.asBackend());
    try std.testing.expectEqual(@as(usize, 1), dialog.connectionCount());
    try dialog.applyLiveBlockedEvent("registry.npmjs.org:443", 4, null);
    try std.testing.expectEqual(@as(usize, 1), dialog.connectionCount());
}
