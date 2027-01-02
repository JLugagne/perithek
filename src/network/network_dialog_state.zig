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

pub const RequestOutcome = enum { completed, prompted, failed };

pub fn scrollStart(selected: usize, total: usize, rows: usize) usize {
    if (rows == 0 or total <= rows) return 0;
    if (selected >= rows) return @min(selected - rows + 1, total - rows);
    return 0;
}

pub fn decisionWord(decision: sandbox.backend.Decision) []const u8 {
    return switch (decision) {
        .allow => "allow",
        .deny => "deny",
    };
}

pub fn filterWord(filter: ConnectionFilter) []const u8 {
    return switch (filter) {
        .all => "All",
        .blocked => "Blocked",
        .allowed => "Allowed",
    };
}

pub fn scopeWord(scope: policy.RuleScope) []const u8 {
    return switch (scope) {
        .sandbox => "sandbox",
        .global => "global",
        .org => "org",
        .kit => "kit",
    };
}

pub fn validationMessage(err: anyerror) []const u8 {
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

    pub fn freeConnections(self: *NetworkDialog) void {
        const old = self.connections;
        self.connections = &.{};
        sandbox.backend.freeItems(sandbox.backend.NetworkLogEntry, self.allocator, old);
    }

    pub fn freeCheckedHosts(self: *NetworkDialog) void {
        for (self.checked_hosts.items) |host| self.allocator.free(host);
        self.checked_hosts.deinit(self.allocator);
        self.checked_hosts = .empty;
    }

    pub fn freeRules(self: *NetworkDialog) void {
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

    pub fn clearPending(self: *NetworkDialog) void {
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

    pub fn clearFeedback(self: *NetworkDialog) void {
        if (self.error_text) |text| self.allocator.free(text);
        if (self.notice_text) |text| self.allocator.free(text);
        if (self.success_text) |text| self.allocator.free(text);
        self.error_text = null;
        self.notice_text = null;
        self.success_text = null;
    }

    pub fn setError(self: *NetworkDialog, text: []const u8) Error!void {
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

    pub fn setSuccess(self: *NetworkDialog, text: []const u8) Error!void {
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

    pub fn setDecisionSuccess(self: *NetworkDialog, decision: sandbox.backend.Decision, host: []const u8) Error!void {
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

    pub fn setBatchFeedback(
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

    pub fn setBackendError(self: *NetworkDialog, prefix: []const u8, be: *const sandbox.backend.BackendError) Error!void {
        const stderr = be.sanitizedStderr();
        const raw = if (stderr.len > 0)
            std.fmt.allocPrint(self.allocator, "{s}: {s}: {s}", .{ prefix, be.summary(), stderr }) catch return error.OutOfMemory
        else
            std.fmt.allocPrint(self.allocator, "{s}: {s}", .{ prefix, be.summary() }) catch return error.OutOfMemory;
        defer self.allocator.free(raw);
        try self.setError(raw);
    }

    pub fn setErrorFmt(self: *NetworkDialog, comptime fmt: []const u8, args: anytype) Error!void {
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

    pub fn syncTuiCounters(self: *NetworkDialog) void {
        if (self.status_bar) |bar| self.approvals.applyToStatusBar(bar);
        if (self.osc2) |osc| self.approvals.applyToOsc2(osc, self.unread_count);
    }

    pub fn clampConnections(self: *NetworkDialog) void {
        const count = self.connectionCount();
        if (count == 0) {
            self.selected_connection = 0;
        } else if (self.selected_connection >= count) {
            self.selected_connection = count - 1;
        }
    }

    pub fn clampRules(self: *NetworkDialog) void {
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

    pub fn removeCheckedHost(self: *NetworkDialog, host: []const u8) bool {
        for (self.checked_hosts.items, 0..) |checked, index| {
            if (std.mem.eql(u8, checked, host)) {
                _ = self.checked_hosts.orderedRemove(index);
                self.allocator.free(checked);
                return true;
            }
        }
        return false;
    }

    pub fn addCheckedHost(self: *NetworkDialog, host: []const u8) Error!void {
        if (self.isHostChecked(host)) return;
        const copy = self.allocator.dupe(u8, host) catch return error.OutOfMemory;
        errdefer self.allocator.free(copy);
        self.checked_hosts.append(self.allocator, copy) catch return error.OutOfMemory;
    }

    pub fn pruneCheckedHosts(self: *NetworkDialog) void {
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

    pub fn freeTargetHosts(self: *NetworkDialog, hosts: *std.ArrayListUnmanaged([]u8)) void {
        for (hosts.items) |host| self.allocator.free(host);
        hosts.deinit(self.allocator);
        hosts.* = .empty;
    }

    pub fn collectVisibleCheckedTargets(self: *NetworkDialog) Error!std.ArrayListUnmanaged([]u8) {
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

    pub fn replaceConnectionsFromOwned(self: *NetworkDialog, owned: []sandbox.backend.NetworkLogEntry) void {
        self.freeConnections();
        self.connections = owned;
        self.clampConnections();
        self.pruneCheckedHosts();
    }

    /// Apply a live blocked-connection event to the connection list without
    /// waiting for a full backend refresh.
    /// @implements(NET-APR-002.I2#ba7a5fd9)
    pub fn applyLiveBlockedEvent(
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

    pub fn safeRefresh(self: *NetworkDialog, backend: sandbox.backend.SbxBackend) Error!void {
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

    pub fn matchesFilter(filter: ConnectionFilter, decision: sandbox.backend.Decision) bool {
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

    pub fn handleRootKey(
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

    pub fn approveSelected(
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

    pub fn dismissSelectedApproval(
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

    pub fn moveSelectionDown(self: *NetworkDialog) void {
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

    pub fn moveSelectionUp(self: *NetworkDialog) void {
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

    pub fn moveSelectionPage(self: *NetworkDialog, forward: bool) void {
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

    pub fn handleSubFormKey(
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

    pub fn applyOperationError(self: *NetworkDialog, err: anyerror, backend_message: ?[]const u8) Error!void {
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

    pub fn handleConfirmKey(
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

    pub fn requestDecision(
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

    pub fn batchDecision(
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

    pub fn openConflictConfirm(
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

    pub fn promptRemoveSelectedRule(self: *NetworkDialog) Error!void {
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
